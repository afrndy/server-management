<?php

namespace App\Http\Middleware;

use App\Models\User;
use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Admins can reach root on every server and manage all accounts: until they have set up
 * two-factor authentication, every page sends them to Account Security to do so.
 * Turned off with REQUIRE_ADMIN_2FA=false (config auth.require_admin_two_factor).
 */
class EnsureAdminHasTwoFactor
{
    /**
     * @param  Closure(Request): (Response)  $next
     */
    public function handle(Request $request, Closure $next): Response
    {
        $user = $request->user();

        if (config('auth.require_admin_two_factor') && $user instanceof User && $user->isAdmin() && ! $user->hasTwoFactorEnabled()) {
            if ($request->expectsJson()) {
                abort(403, 'Set up two-factor authentication on the Account Security page first.');
            }

            return redirect()->route('account.security')
                ->with('warning', 'Admin accounts must use two-factor authentication. Set it up to continue.');
        }

        return $next($request);
    }
}
