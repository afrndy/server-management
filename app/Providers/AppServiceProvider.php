<?php

namespace App\Providers;

use App\Models\User;
use Illuminate\Support\Facades\Gate;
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
    }
}
