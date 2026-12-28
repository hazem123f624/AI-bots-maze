<?php

declare(strict_types=1);

namespace Dsf\Tests;

use Dsf\Action;
use Dsf\Client;
use Dsf\Kind;
use PHPUnit\Framework\TestCase;

final class ClientTest extends TestCase
{
    public function test_a_missing_agent_never_breaks_the_application(): void
    {
        $messages = [];
        $client = new Client('/nonexistent/agent.sock', logger: function (string $m) use (&$messages): void {
            $messages[] = $m;
        });
        $secret = 'DSF_SYNTHETIC_APITOKEN_'.str_repeat('a', 32);

        self::assertNull($client->health());
        self::assertNull($client->registerResource(Kind::Configuration, 'routes/admin'));
        self::assertFalse($client->interaction('res_1', Action::Read));
        self::assertFalse($client->event('decoy.file.read', 'high', 'res_1'));
        self::assertFalse($client->checkCanary($secret));
        self::assertSame('agent not reachable', $client->lastError());
        self::assertCount(1, $messages, 'one message per outage');
        self::assertStringNotContainsString($secret, $messages[0]);
    }

    public function test_a_hung_agent_costs_one_timeout(): void
    {
        $path = sys_get_temp_dir().'/dsf-'.bin2hex(random_bytes(4)).'.sock';
        $server = stream_socket_server('unix://'.$path);
        self::assertNotFalse($server);
        try {
            $client = new Client($path, timeoutMs: 100);
            $start = microtime(true);
            for ($i = 0; $i < 20; $i++) {
                self::assertNull($client->health());
            }
            self::assertLessThan(1.0, microtime(true) - $start);
        } finally {
            fclose($server);
            unlink($path);
        }
    }

    public function test_ordinary_values_are_never_sent(): void
    {
        $client = new Client('/nonexistent/agent.sock');

        self::assertFalse($client->checkCanary('hunter2'));
        self::assertNull($client->lastError(), 'no connection was attempted');
    }

    public function test_actor_references_are_stable_and_opaque(): void
    {
        $ref = Client::actorRef('session-42', 'key');

        self::assertSame($ref, Client::actorRef('session-42', 'key'));
        self::assertNotSame($ref, Client::actorRef('session-42', 'other'));
        self::assertMatchesRegularExpression('/^actor_[0-9a-f]{32}$/', $ref);
    }
}
