<?php

namespace App\Http\Controllers;

use App\Models\User;
use App\Services\AuditLogger;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;

class AuthController extends Controller
{
    public function __construct(
        protected AuditLogger $audit
    ) {}

    /**
     * Show login form
     */
    public function showLoginForm()
    {
        if (Auth::check()) {
            return redirect()->route('dashboard');
        }

        return view('auth.login');
    }

    /**
     * Handle login submission
     */
    public function login(Request $request)
    {
        $credentials = $request->validate([
            'username' => 'required|string',
            'password' => 'required|string',
        ]);

        $remember = $request->boolean('remember');

        // Validate only; the session is not logged in until every check (status, 2FA) passes.
        if (! Auth::validate(['email' => $credentials['username'], 'password' => $credentials['password']])) {
            $this->audit->log('auth.login_failed', "Failed login for '{$credentials['username']}'", metadata: ['username' => $credentials['username']]);

            return back()->withInput($request->only('username', 'remember'))
                ->withErrors([
                    'username' => 'The provided credentials do not match our records.',
                ]);
        }

        /** @var User $user */
        $user = Auth::getLastAttempted();

        if (! $user->isActive()) {
            $this->audit->log('auth.login_blocked', 'Login refused: account is deactivated', actor: $user);

            return back()->withInput($request->only('username', 'remember'))
                ->withErrors([
                    'username' => 'Your account has been deactivated. Please contact an administrator.',
                ]);
        }

        if ($user->hasTwoFactorEnabled()) {
            $request->session()->regenerate();
            $request->session()->put(TwoFactorChallengeController::SESSION_KEY, [
                'user_id' => $user->id,
                'remember' => $remember,
                'expires_at' => now()->addMinutes(TwoFactorChallengeController::TTL_MINUTES)->timestamp,
            ]);

            return redirect()->route('two-factor.challenge');
        }

        Auth::login($user, $remember);
        $request->session()->regenerate();
        $this->audit->log('auth.login', 'Signed in');

        return redirect()->intended(route('dashboard'))
            ->with('success', 'Welcome back, '.$user->name.'!');
    }

    /**
     * Handle logout
     */
    public function logout(Request $request)
    {
        if (Auth::check()) {
            $this->audit->log('auth.logout', 'Signed out');
        }

        Auth::logout();
        $request->session()->invalidate();
        $request->session()->regenerateToken();

        return redirect()->route('login')
            ->with('success', 'You have been successfully logged out.');
    }
}
