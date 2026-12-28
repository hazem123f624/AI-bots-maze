<?php

return [
    'socket' => env('DSF_AGENT_SOCKET', '/run/dsf/agent.sock'),
    'actor_key' => env('DSF_ACTOR_KEY', 'change-me'),
];
