<?php

namespace App\Providers;

use App\Models\Server;
use App\Models\User;
use App\Services\QueueMonitor;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\Queue;
use Illuminate\Support\Facades\View;
use Illuminate\Support\ServiceProvider;
use Illuminate\Validation\Rules\Password;

class AppServiceProvider extends ServiceProvider
{
    /**
     * Register any application services.
     */
    public function register(): void
    {
        //
    }

    /**
     * Bootstrap any application services.
     */
    public function boot(): void
    {
        Gate::define('manage-servers', fn (User $user): bool => $user->canManageServers());
        Gate::define('manage-users', fn (User $user): bool => $user->isAdmin());
        Gate::define('reset-host-keys', fn (User $user): bool => $user->isAdmin());
        Gate::define('view-audit-log', fn (User $user): bool => $user->isAdmin());

        // Accounts here can reach root on production servers: require reasonably strong passwords.
        Password::defaults(fn () => Password::min(10)->letters()->numbers());

        // Lets the Scan Activity page tell whether a queue worker is running.
        Queue::looping(fn () => app(QueueMonitor::class)->heartbeat());
        Queue::before(fn () => app(QueueMonitor::class)->heartbeat());

        // Sidebar badge: scans queued or running right now.
        View::composer('layouts.app', function ($view): void {
            $view->with('activeScanCount', auth()->check() ? Server::query()->scanInProgress()->count() : 0);
        });
    }
}
