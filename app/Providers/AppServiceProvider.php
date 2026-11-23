<?php

namespace App\Providers;

use App\Models\User;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\ServiceProvider;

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
    }
}
