<?php

// The shared scenario of tests/compatibility. Usage: php compat.php <socket> <value>

declare(strict_types=1);

require __DIR__.'/../src/Action.php';
require __DIR__.'/../src/Kind.php';
require __DIR__.'/../src/Client.php';

use Dsf\Action;
use Dsf\Client;
use Dsf\Kind;

$client = new Client($argv[1], integration: 'compat-sdk', timeoutMs: 2000);
$actor = Client::actorRef('session-42', 'key');
$id = $client->registerResource(Kind::Configuration, 'routes/admin');
echo json_encode([
    'resource_id' => $id,
    'interaction' => $client->interaction((string) $id, Action::Read, $actor),
    'event' => $client->event('filesystem.path_traversal_attempted', 'high', metadata: ['route' => '/files', 'attempts' => 3], actorRef: $actor),
    'canary' => $client->checkCanary($argv[2], used: true, actorRef: $actor),
    'ordinary' => $client->checkCanary('hunter2'),
    'unknown' => $client->interaction('res_absent', Action::Read),
    'actor' => $actor,
]), "\n";
