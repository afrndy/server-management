<?php

namespace App\Http\Controllers;

use App\Models\User;
use App\Services\AuditLogger;
use App\Services\TwoFactorAuthenticator;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;

/**
 * Second login step for users with 2FA: the password was already verified
 * (AuthController), the user id waits in the session until a code is given.
 */
class TwoFactorChallengeController extends Controller
{
    public const SESSION_KEY = 'login.two_factor';

    /**
     * Pending challenges expire so an abandoned half-login can't be resumed later.
     */
    public const TTL_MINUTES = 5;

    public function __construct(
        protected TwoFactorAuthenticator $twoFactor,
        protected AuditLogger $audit
    ) {}

    public function show(Request $request)
    {
        if (! $this->pendingUser($request)) {
            return redirect()->route('login');
        }

        return view('auth.two-factor-challenge');
    }

    public function store(Request $request)
    {
        $user = $this->pendingUser($request);
        if (! $user) {
            return redirect()->route('login')->withErrors(['username' => 'Your sign-in session expired. Please sign in again.']);
        }

        $request->validate([
            'code' => 'nullable|string|max:20',
            'recovery_code' => 'nullable|string|max:20',
        ]);

        $usedRecoveryCode = false;

        if ($request->filled('recovery_code')) {
            $remaining = $this->twoFactor->useRecoveryCode($user->two_factor_recovery_codes ?? [], $request->recovery_code);
            if ($remaining === null) {
                return $this->fail($user, 'The recovery code is invalid or was already used.');
            }
            $user->forceFill(['two_factor_recovery_codes' => $remaining])->save();
            $usedRecoveryCode = true;
        } else {
            $step = $this->twoFactor->verify($user->two_factor_secret, (string) $request->code, $user->two_factor_last_used_step);
            if ($step === null) {
                return $this->fail($user, 'The authentication code is invalid.');
            }
            $user->forceFill(['two_factor_last_used_step' => $step])->save();
        }

        $remember = (bool) $request->session()->get(self::SESSION_KEY.'.remember', false);
        $request->session()->forget(self::SESSION_KEY);

        Auth::login($user, $remember);
        $request->session()->regenerate();

        $this->audit->log('auth.login', $usedRecoveryCode ? 'Signed in with a 2FA recovery code' : 'Signed in (2FA)', metadata: [
            'two_factor' => $usedRecoveryCode ? 'recovery_code' : 'totp',
            'recovery_codes_left' => $usedRecoveryCode ? count($user->two_factor_recovery_codes ?? []) : null,
        ]);

        $redirect = redirect()->intended(route('dashboard'))->with('success', 'Welcome back, '.$user->name.'!');

        if ($usedRecoveryCode) {
            $redirect->with('warning', 'You signed in with a recovery code. '.count($user->two_factor_recovery_codes ?? []).' code(s) left; regenerate them on the Account Security page.');
        }

        return $redirect;
    }

    protected function pendingUser(Request $request): ?User
    {
        $pending = $request->session()->get(self::SESSION_KEY);
        if (! $pending || now()->timestamp > ($pending['expires_at'] ?? 0)) {
            return null;
        }

        $user = User::find($pending['user_id'] ?? null);

        return $user && $user->isActive() && $user->hasTwoFactorEnabled() ? $user : null;
    }

    protected function fail(User $user, string $message)
    {
        $this->audit->log('auth.2fa_failed', 'Invalid second-factor code', metadata: ['user_id' => $user->id], actor: $user);

        return back()->withErrors(['code' => $message]);
    }
}
