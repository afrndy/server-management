<?php

namespace App\Http\Controllers;

use App\Models\User;
use App\Services\AuditLogger;
use App\Services\TwoFactorAuthenticator;
use Illuminate\Http\Request;

/**
 * The signed-in user's own security settings: two-factor authentication.
 */
class AccountSecurityController extends Controller
{
    public function __construct(
        protected TwoFactorAuthenticator $twoFactor,
        protected AuditLogger $audit
    ) {}

    public function show(Request $request)
    {
        /** @var User $user */
        $user = $request->user();

        // Setup in progress: secret stored but not yet confirmed with a code.
        $pendingSecret = ! $user->hasTwoFactorEnabled() ? $user->two_factor_secret : null;

        return view('account.security', [
            'user' => $user,
            'pendingSecret' => $pendingSecret,
            'otpauthUrl' => $pendingSecret ? $this->twoFactor->otpauthUrl($user, $pendingSecret) : null,
            'recoveryCodes' => session('two_factor_recovery_codes'),
        ]);
    }

    /**
     * Start setup: generate a secret the user scans into an authenticator app.
     */
    public function enable(Request $request)
    {
        /** @var User $user */
        $user = $request->user();

        if ($user->hasTwoFactorEnabled()) {
            return back()->with('warning', 'Two-factor authentication is already enabled.');
        }

        $user->forceFill([
            'two_factor_secret' => $this->twoFactor->generateSecret(),
            'two_factor_confirmed_at' => null,
            'two_factor_recovery_codes' => null,
            'two_factor_last_used_step' => null,
        ])->save();

        return redirect()->route('account.security');
    }

    /**
     * Finish setup: prove the app works by entering a current code.
     */
    public function confirm(Request $request)
    {
        /** @var User $user */
        $user = $request->user();
        $request->validate(['code' => 'required|string|max:10']);

        if ($user->hasTwoFactorEnabled() || ! $user->two_factor_secret) {
            return redirect()->route('account.security');
        }

        $step = $this->twoFactor->verify($user->two_factor_secret, $request->code);
        if ($step === null) {
            return back()->withErrors(['code' => 'That code is not valid. Check the time on your phone and try again.']);
        }

        $codes = $this->twoFactor->generateRecoveryCodes();
        $user->forceFill([
            'two_factor_confirmed_at' => now(),
            'two_factor_last_used_step' => $step,
            'two_factor_recovery_codes' => $codes['hashed'],
        ])->save();

        $this->audit->log('auth.2fa_enabled', 'Enabled two-factor authentication');

        return redirect()->route('account.security')
            ->with('success', 'Two-factor authentication is now enabled.')
            ->with('two_factor_recovery_codes', $codes['plain']);
    }

    public function regenerateRecoveryCodes(Request $request)
    {
        /** @var User $user */
        $user = $request->user();
        $request->validate(['password' => 'required|current_password']);

        if (! $user->hasTwoFactorEnabled()) {
            return redirect()->route('account.security');
        }

        $codes = $this->twoFactor->generateRecoveryCodes();
        $user->forceFill(['two_factor_recovery_codes' => $codes['hashed']])->save();
        $this->audit->log('auth.2fa_recovery_regenerated', 'Regenerated 2FA recovery codes');

        return redirect()->route('account.security')
            ->with('success', 'New recovery codes generated. The old ones no longer work.')
            ->with('two_factor_recovery_codes', $codes['plain']);
    }

    public function disable(Request $request)
    {
        /** @var User $user */
        $user = $request->user();
        $request->validate([
            'password' => 'required|current_password',
            'code' => 'nullable|string|max:20',
        ]);

        $wasEnabled = $user->hasTwoFactorEnabled();

        // A stolen password alone (or an unattended session) must not be enough to switch the second factor off.
        if ($wasEnabled && ! $this->provesSecondFactor($user, (string) $request->input('code'))) {
            return back()->withErrors(['code' => 'Enter a current authentication code (or a recovery code) to disable two-factor authentication.']);
        }

        $user->disableTwoFactor();

        if ($wasEnabled) {
            $this->audit->log('auth.2fa_disabled', 'Disabled two-factor authentication');
        }

        return redirect()->route('account.security')->with('success', 'Two-factor authentication is disabled.');
    }

    /**
     * A current TOTP code (not replayed) or an unused recovery code, consumed atomically.
     */
    protected function provesSecondFactor(User $user, string $code): bool
    {
        $code = trim($code);
        if ($code === '') {
            return false;
        }

        return $this->twoFactor->consumeCode($user, $code) !== null;
    }

    /**
     * Admin: remove 2FA from another account (lost phone and no recovery codes).
     */
    public function adminReset(Request $request, User $user)
    {
        $user->disableTwoFactor();
        // The reset is for a lost phone, possibly a compromised account: sign it out everywhere.
        $user->endSessions();
        $this->audit->log('auth.2fa_reset_by_admin', "Reset two-factor authentication for {$user->email}", metadata: ['user_id' => $user->id]);

        return back()->with('success', "Two-factor authentication was removed from {$user->name}. They can set it up again after signing in.");
    }
}
