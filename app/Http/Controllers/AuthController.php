<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;

class AuthController extends Controller
{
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
            return back()->withInput($request->only('username', 'remember'))
                ->withErrors([
                    'username' => 'The provided credentials do not match our records.',
                ]);
        }

        if (! Auth::user()->isActive()) {
            Auth::logout();

            return back()->withInput($request->only('username', 'remember'))
                ->withErrors([
                    'username' => 'Your account has been deactivated. Please contact an administrator.',
                ]);
        }

        $request->session()->regenerate();

        return redirect()->intended(route('dashboard'))
            ->with('success', 'Welcome back, '.Auth::user()->name.'!');
    }

    /**
     * Handle logout
     */
    public function logout(Request $request)
    {
        Auth::logout();
        $request->session()->invalidate();
        $request->session()->regenerateToken();

        return redirect()->route('login')
            ->with('success', 'You have been successfully logged out.');
    }
}
