<?php

use App\Http\Middleware\EnsureUserIsActive;
use App\Http\Middleware\SecurityHeaders;
use App\Services\AuditLogger;
use Illuminate\Foundation\Application;
use Illuminate\Foundation\Configuration\Exceptions;
use Illuminate\Foundation\Configuration\Middleware;
use Illuminate\Http\Exceptions\ThrottleRequestsException;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\RateLimiter;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(
        web: __DIR__.'/../routes/web.php',
        commands: __DIR__.'/../routes/console.php',
        health: '/up',
    )
    ->withMiddleware(function (Middleware $middleware): void {
        $middleware->web(append: [
            SecurityHeaders::class,
            EnsureUserIsActive::class,
        ]);
    })
    ->withExceptions(function (Exceptions $exceptions): void {
        // A failed form would otherwise copy these into the (unencrypted) session as old input.
        $exceptions->dontFlash(['ssh_password', 'ssh_private_key', 'ssh_key_passphrase', 'privilege_password']);

        $exceptions->shouldRenderJsonWhen(
            fn (Request $request) => $request->is('api/*') || $request->expectsJson(),
        );

        // UserFacingError reports an exception and the caller may report it again: log it once.
        $exceptions->dontReportDuplicates();

        // Refused (403) and rate-limited (429) requests leave a trace in the audit log: they show
        // someone probing for access or guessing passwords. At most one entry per user/address,
        // route and minute, so a flood cannot fill the table. Returning null keeps the normal response.
        $exceptions->render(function (AccessDeniedHttpException|ThrottleRequestsException $e, Request $request) {
            $isThrottle = $e instanceof ThrottleRequestsException;
            $route = $request->route()?->getName() ?? $request->path();
            $who = $request->user()?->id ?? $request->ip();

            if (RateLimiter::attempt('audit-refused:'.($isThrottle ? 'throttle' : 'denied').":{$who}:{$route}", 1, fn () => true, 60)) {
                app(AuditLogger::class)->log(
                    $isThrottle ? 'security.rate_limited' : 'security.access_denied',
                    ($isThrottle ? 'Too many requests to ' : 'Access denied to ').$request->method().' '.$route,
                    metadata: [
                        'route' => $route,
                        'username' => $route === 'login' || $request->is('login') ? mb_substr((string) $request->input('username'), 0, 255) : null,
                    ],
                );
            }

            return null;
        });
    })->create();
