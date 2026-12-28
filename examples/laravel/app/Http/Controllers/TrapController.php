<?php

declare(strict_types=1);

namespace App\Http\Controllers;

use App\Http\Requests\LoginRequest;
use Dsf\Action;
use Dsf\Client;
use Dsf\Kind;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

class TrapController
{
    public function __construct(private readonly Client $dsf) {}

    /** A route nothing links to: whoever asks is looking around. */
    public function adminBackup(Request $request): JsonResponse
    {
        $id = $this->dsf->registerResource(Kind::Configuration, 'routes/admin/backup');
        if ($id !== null) {
            $this->dsf->interaction($id, Action::Accessed, $this->actor($request));
        }

        return response()->json(['error' => 'not found'], 404);
    }

    public function login(LoginRequest $request): JsonResponse
    {
        $this->dsf->checkCanary($request->string('password')->value(), used: true, actorRef: $this->actor($request));

        return response()->json(['error' => 'invalid credentials'], 401);
    }

    public function me(Request $request): JsonResponse
    {
        $this->dsf->checkCanary((string) $request->bearerToken(), used: true, actorRef: $this->actor($request));

        return response()->json(['error' => 'invalid token'], 401);
    }

    public function files(Request $request): JsonResponse
    {
        $segments = preg_split('#[\\\\/]#', $request->string('name')->value()) ?: [];
        if (in_array('..', $segments, true)) {
            $this->dsf->event(
                'filesystem.path_traversal_attempted',
                'high',
                metadata: ['route' => '/files'],
                actorRef: $this->actor($request),
            );
        }

        return response()->json(['error' => 'not found'], 404);
    }

    private function actor(Request $request): string
    {
        return Client::actorRef($request->ip().'|'.$request->userAgent(), (string) config('dsf.actor_key'));
    }
}
