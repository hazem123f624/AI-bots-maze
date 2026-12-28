<?php

declare(strict_types=1);

namespace App\Providers;

use Dsf\Client;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\ServiceProvider;

class AppServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->app->singleton(Client::class, fn (): Client => new Client(
            (string) config('dsf.socket'),
            integration: 'laravel-app',
            logger: static fn (string $message) => Log::warning($message),
        ));
    }
}
