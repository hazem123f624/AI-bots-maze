<?php

declare(strict_types=1);

namespace Dsf;

use Closure;
use JsonException;

/**
 * Talks to the DSF Local Agent over its Unix socket.
 *
 * Monitoring must never break the application, so no method throws for a
 * missing, slow or failing agent: they return false or null. After a transport
 * failure the agent is left alone for a cooldown, so an outage costs one short
 * timeout rather than one per call.
 */
final class Client
{
    private const CANARY_PREFIX = 'DSF_SYNTHETIC_';

    private float $unavailableUntil = 0.0;

    /** @var array{project_id: string, agent_id: string}|null */
    private ?array $identity = null;

    private ?string $lastError = null;

    /**
     * @param  string  $socketPath  the agent's integration socket
     * @param  string  $integration  names this application in events: a-z, 0-9 and hyphens
     * @param  Closure(string): void|null  $logger  receives one message per outage, never values
     */
    public function __construct(
        private readonly string $socketPath,
        private readonly string $integration = 'php-app',
        private readonly int $timeoutMs = 300,
        private readonly float $cooldownSeconds = 5.0,
        private readonly ?Closure $logger = null,
        private readonly ?string $process = null,
    ) {}

    /**
     * An opaque reference to one actor, for example from a session ID. Keyed,
     * so that it cannot be turned back into the value.
     */
    public static function actorRef(string $value, string $key): string
    {
        return 'actor_'.substr(hash_hmac('sha256', $value, $key), 0, 32);
    }

    /** Why the last call failed, or null. */
    public function lastError(): ?string
    {
        return $this->lastError;
    }

    /** @return array<string, mixed>|null the agent's health report */
    public function health(): ?array
    {
        [$status, $body] = $this->request('GET', '/v1/health');

        return $status === 200 ? $body : null;
    }

    /**
     * Declares something of this application as a decoy, such as a trap route.
     * Safe to repeat: the same kind and name give the same ID.
     */
    public function registerResource(Kind $kind, string $name): ?string
    {
        [$status, $body] = $this->request('POST', '/v1/resources', ['kind' => $kind->value, 'name' => $name]);
        $id = $body['resource_id'] ?? null;

        return $status === 200 && is_string($id) ? $id : null;
    }

    /** Reports something that happened to a registered decoy. */
    public function interaction(string $resourceId, Action $action, ?string $actorRef = null): bool
    {
        [$status] = $this->request('POST', '/v1/interactions', [
            'resource_id' => $resourceId,
            'action' => $action->value,
            'source' => $this->source($actorRef),
        ]);

        return $status === 200;
    }

    /**
     * Sends an event the agent cannot derive itself, such as
     * filesystem.path_traversal_attempted. Never put secrets in metadata.
     *
     * @param  array<string, scalar|null>  $metadata
     */
    public function event(
        string $type,
        string $severity,
        ?string $resourceId = null,
        array $metadata = [],
        ?string $actorRef = null,
    ): bool {
        $identity = $this->identity();
        if ($identity === null) {
            return false;
        }
        $event = [
            'event_id' => 'evt_'.bin2hex(random_bytes(16)),
            'schema_version' => '1.0',
            ...$identity,
            'event_type' => $type,
            'severity' => $severity,
            'timestamp' => gmdate('Y-m-d\TH:i:s\Z'),
            'source' => $this->source($actorRef),
        ];
        if ($resourceId !== null) {
            $event['resource_id'] = $resourceId;
        }
        if ($metadata !== []) {
            $event['metadata'] = $metadata;
        }
        [$status, $body] = $this->request('POST', '/v1/events', ['events' => [$event]]);
        $result = $body['results'][0]['status'] ?? null;
        if ($status === 200 && $result !== 'accepted') {
            $this->lastError = 'event '.(is_string($result) ? $result : 'refused');
        }

        return $status === 200 && $result === 'accepted';
    }

    /**
     * Checks a value somebody submitted, such as a password or API key.
     *
     * Only values that look like DSF canaries leave the application, so real
     * credentials are never sent anywhere. A true result never means access
     * should be granted.
     *
     * @param  bool  $used  true where the value was evaluated as a credential
     */
    public function checkCanary(#[\SensitiveParameter] string $value, bool $used = false, ?string $actorRef = null): bool
    {
        $value = trim($value);
        if (! str_starts_with($value, self::CANARY_PREFIX) || strlen($value) > 128) {
            return false;
        }
        [$status, $body] = $this->request('POST', '/v1/canaries/check', [
            'value' => $value,
            'used' => $used,
            'source' => $this->source($actorRef),
        ]);

        return $status === 200 && ($body['match'] ?? false) === true;
    }

    /**
     * Returns a decoy's content to serve it, reporting that it was opened and
     * read. Null if the file cannot be read.
     */
    public function readDecoy(string $path, string $resourceId, ?string $actorRef = null): ?string
    {
        $content = is_file($path) ? file_get_contents($path) : false;
        if ($content === false) {
            $this->lastError = 'decoy not readable';

            return null;
        }
        $this->interaction($resourceId, Action::Opened, $actorRef);
        $this->interaction($resourceId, Action::Read, $actorRef);

        return $content;
    }

    /** @return array{project_id: string, agent_id: string}|null */
    private function identity(): ?array
    {
        if ($this->identity === null) {
            $health = $this->health();
            if (is_string($health['project_id'] ?? null) && is_string($health['agent_id'] ?? null)) {
                $this->identity = ['project_id' => $health['project_id'], 'agent_id' => $health['agent_id']];
            }
        }

        return $this->identity;
    }

    /** @return array<string, string> */
    private function source(?string $actorRef): array
    {
        return array_filter(
            ['integration' => $this->integration, 'process' => $this->process, 'actor_ref' => $actorRef],
            static fn (?string $v): bool => $v !== null && $v !== '',
        );
    }

    /**
     * @param  array<string, mixed>|null  $payload
     * @return array{0: int, 1: array<string, mixed>} status 0 when the agent was not reached
     */
    private function request(string $method, string $path, ?array $payload = null): array
    {
        if (microtime(true) < $this->unavailableUntil) {
            return [0, []];
        }
        try {
            $body = $payload === null ? null : json_encode($payload, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        } catch (JsonException) {
            $this->lastError = 'value cannot be encoded as JSON';

            return [0, []];
        }

        $handle = curl_init('http://agent'.$path);
        curl_setopt_array($handle, [
            CURLOPT_UNIX_SOCKET_PATH => $this->socketPath,
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_CONNECTTIMEOUT_MS => $this->timeoutMs,
            CURLOPT_TIMEOUT_MS => $this->timeoutMs,
            CURLOPT_NOSIGNAL => true,
            CURLOPT_HTTPHEADER => ['Content-Type: application/json', 'Expect:'],
        ]);
        if ($body !== null) {
            curl_setopt($handle, CURLOPT_POSTFIELDS, $body);
        }
        $response = curl_exec($handle);
        $status = (int) curl_getinfo($handle, CURLINFO_RESPONSE_CODE);
        $error = curl_errno($handle);
        curl_close($handle);

        if (! is_string($response) || $error !== 0) {
            $this->unavailable('agent not reachable');

            return [0, []];
        }
        $decoded = json_decode($response, true);
        if (! is_array($decoded)) {
            $this->unavailable('unexpected answer from agent');

            return [0, []];
        }
        $this->lastError = $status < 300 ? null : 'agent answered '.$status;

        return [$status, $decoded];
    }

    private function unavailable(string $reason): void
    {
        $this->lastError = $reason;
        $this->unavailableUntil = microtime(true) + $this->cooldownSeconds;
        if ($this->logger !== null) {
            ($this->logger)('DSF: '.$reason);
        }
    }
}
