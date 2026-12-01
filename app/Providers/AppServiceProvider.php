<?php

namespace App\Providers;

use App\Models\Server;
use App\Models\User;
use App\Services\AuditLogger;
use App\Services\QueueMonitor;
use Illuminate\Auth\Events\Login;
use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Http\Request;
use Illuminate\Pagination\Paginator;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\Queue;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Facades\View;
use Illuminate\Support\ServiceProvider;
use Illuminate\Support\Str;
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
        // The UI is Bootstrap 5; Laravel's default pagination markup is Tailwind and renders unstyled.
        Paginator::useBootstrapFive();

        Gate::define('manage-servers', fn (User $user): bool => $user->canManageServers());
        Gate::define('use-terminal', fn (User $user): bool => $user->isAdmin());
        Gate::define('manage-users', fn (User $user): bool => $user->isAdmin());
        Gate::define('reset-host-keys', fn (User $user): bool => $user->isAdmin());
        Gate::define('view-audit-log', fn (User $user): bool => $user->isAdmin());

        // Accounts here can reach root on production servers: require reasonably strong passwords.
        Password::defaults(function (): Password {
            $rule = Password::min(10)->letters()->numbers();

            // Checks the Have I Been Pwned range API (only a hash prefix is sent); tests stay offline.
            return $this->app->runningUnitTests() ? $rule : $rule->uncompromised();
        });

        // Per name and address, plus per name alone so many addresses cannot guess one account's password.
        RateLimiter::for('login', function (Request $request): array {
            $username = Str::lower((string) $request->input('username'));

            return [
                Limit::perMinute(5)->by('login:'.$username.'|'.$request->ip()),
                Limit::perMinute(20)->by('login-user:'.$username),
            ];
        });

        // SSH tests and terminal commands open connections from this host to any address an operator types.
        RateLimiter::for('ssh', fn (Request $request): Limit => Limit::perMinute(30)->by('ssh:'.($request->user()?->id ?: $request->ip())));

        // Scan and cancel requests: each scan holds the single queue worker for minutes.
        RateLimiter::for('scans', fn (Request $request): Limit => Limit::perMinute(10)->by('scans:'.($request->user()?->id ?: $request->ip())));

        // A session restored from the "remember me" cookie skips the password and 2FA: leave a trace.
        Event::listen(function (Login $event): void {
            if (Auth::guard($event->guard)->viaRemember()) {
                app(AuditLogger::class)->log('auth.login', 'Signed in from a "remember me" cookie', metadata: ['via_remember' => true], actor: $event->user instanceof User ? $event->user : null);
            }
        });

        // Lets the Scan Activity page tell whether a queue worker is running.
        Queue::looping(fn () => app(QueueMonitor::class)->heartbeat());
        Queue::before(fn () => app(QueueMonitor::class)->heartbeat());

        // Sidebar badge: scans queued or running right now.
        View::composer('layouts.app', function ($view): void {
            $view->with('activeScanCount', auth()->check() ? Server::query()->scanInProgress()->count() : 0);
        });
    }
}
