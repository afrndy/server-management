<?php

namespace App\Http\Controllers;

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

        if (! Auth::attempt(['email' => $credentials['username'], 'password' => $credentials['password']], $remember)) {
            $this->audit->log('auth.login_failed', "Failed login for '{$credentials['username']}'", metadata: ['username' => $credentials['username']]);

            return back()->withInput($request->only('username', 'remember'))
                ->withErrors([
                    'username' => 'The provided credentials do not match our records.',
                ]);
        }

        if (! Auth::user()->isActive()) {
            $this->audit->log('auth.login_blocked', 'Login refused: account is deactivated', actor: Auth::user());
            Auth::logout();

            return back()->withInput($request->only('username', 'remember'))
                ->withErrors([
                    'username' => 'Your account has been deactivated. Please contact an administrator.',
                ]);
        }

        $request->session()->regenerate();
        $this->audit->log('auth.login', 'Signed in');

        return redirect()->intended(route('dashboard'))
            ->with('success', 'Welcome back, '.Auth::user()->name.'!');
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
