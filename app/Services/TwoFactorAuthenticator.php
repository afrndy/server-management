<?php

namespace App\Services;

use App\Models\User;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Str;

/**
 * Time-based one-time passwords (RFC 6238: 30 s steps, 6 digits, HMAC-SHA1),
 * compatible with Google Authenticator, Authy, 1Password, etc.
 */
class TwoFactorAuthenticator
{
    protected const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

    protected const STEP_SECONDS = 30;

    protected const DIGITS = 6;

    /**
     * Accept one step of clock drift either way.
     */
    protected const WINDOW = 1;

    public const RECOVERY_CODE_COUNT = 8;

    public function generateSecret(): string
    {
        return self::base32Encode(random_bytes(20));
    }

    public function otpauthUrl(User $user, string $secret): string
    {
        $issuer = config('app.name');
        $label = rawurlencode($issuer.':'.$user->email);

        return "otpauth://totp/{$label}?".http_build_query([
            'secret' => $secret,
            'issuer' => $issuer,
            'algorithm' => 'SHA1',
            'digits' => self::DIGITS,
            'period' => self::STEP_SECONDS,
        ]);
    }

    /**
     * The code for a given Unix time (exposed for tests and clock checks).
     */
    public function codeAt(string $secret, int $timestamp): string
    {
        return $this->codeForStep($secret, intdiv($timestamp, self::STEP_SECONDS));
    }

    /**
     * Returns the matched time step, or null. Steps at or before $lastUsedStep
     * are rejected so an intercepted code cannot be replayed.
     */
    public function verify(string $secret, string $code, ?int $lastUsedStep = null, ?int $timestamp = null): ?int
    {
        $code = preg_replace('/\s+/', '', $code);
        if (! preg_match('/^\d{'.self::DIGITS.'}$/', $code)) {
            return null;
        }

        // now() (not time()) so tests can freeze the clock.
        $currentStep = intdiv($timestamp ?? now()->getTimestamp(), self::STEP_SECONDS);

        for ($offset = -self::WINDOW; $offset <= self::WINDOW; $offset++) {
            $step = $currentStep + $offset;
            if ($lastUsedStep !== null && $step <= $lastUsedStep) {
                continue;
            }
            if (hash_equals($this->codeForStep($secret, $step), $code)) {
                return $step;
            }
        }

        return null;
    }

    /**
     * @return array{plain: array<int, string>, hashed: array<int, string>}
     */
    public function generateRecoveryCodes(): array
    {
        $plain = [];
        for ($i = 0; $i < self::RECOVERY_CODE_COUNT; $i++) {
            $plain[] = Str::lower(Str::random(5).'-'.Str::random(5));
        }

        return [
            'plain' => $plain,
            'hashed' => array_map(fn (string $code): string => Hash::make($code), $plain),
        ];
    }

    /**
     * Consume a recovery code (single use). Returns the remaining hashes, or null if invalid.
     *
     * @param  array<int, string>  $hashedCodes
     * @return array<int, string>|null
     */
    public function useRecoveryCode(array $hashedCodes, string $code): ?array
    {
        $code = Str::lower(trim($code));

        foreach ($hashedCodes as $index => $hash) {
            if (Hash::check($code, $hash)) {
                unset($hashedCodes[$index]);

                return array_values($hashedCodes);
            }
        }

        return null;
    }

    /**
     * Check and use up a second-factor code for $user: a TOTP code (its step is stored so it cannot be
     * replayed) or a recovery code (removed). The user row is locked while checking, so two parallel
     * requests can never both succeed with the same code.
     *
     * @param  'totp'|'recovery_code'|null  $kind  null: a 6-digit code is TOTP, anything else a recovery code
     * @return 'totp'|'recovery_code'|null the kind that was accepted, or null
     */
    public function consumeCode(User $user, string $code, ?string $kind = null): ?string
    {
        $kind ??= preg_match('/^\s*\d{'.self::DIGITS.'}\s*$/', $code) ? 'totp' : 'recovery_code';

        $accepted = DB::transaction(function () use ($user, $code, $kind): ?array {
            $locked = User::query()->whereKey($user->getKey())->lockForUpdate()->first();
            if (! $locked || ! $locked->hasTwoFactorEnabled()) {
                return null;
            }

            if ($kind === 'recovery_code') {
                $remaining = $this->useRecoveryCode($locked->two_factor_recovery_codes ?? [], $code);
                if ($remaining === null) {
                    return null;
                }
                $locked->forceFill(['two_factor_recovery_codes' => $remaining])->save();

                return ['two_factor_recovery_codes' => $remaining];
            }

            $step = $this->verify($locked->two_factor_secret, $code, $locked->two_factor_last_used_step);
            if ($step === null) {
                return null;
            }
            $locked->forceFill(['two_factor_last_used_step' => $step])->save();

            return ['two_factor_last_used_step' => $step];
        });

        if ($accepted === null) {
            return null;
        }

        // Keep the caller's instance in step with the row.
        $user->forceFill($accepted)->syncOriginalAttributes(array_keys($accepted));

        return $kind;
    }

    protected function codeForStep(string $secret, int $step): string
    {
        $key = self::base32Decode($secret);
        $hash = hash_hmac('sha1', pack('N2', 0, $step), $key, true);
        $offset = ord($hash[19]) & 0x0F;
        $binary = ((ord($hash[$offset]) & 0x7F) << 24)
            | (ord($hash[$offset + 1]) << 16)
            | (ord($hash[$offset + 2]) << 8)
            | ord($hash[$offset + 3]);

        return str_pad((string) ($binary % (10 ** self::DIGITS)), self::DIGITS, '0', STR_PAD_LEFT);
    }

    public static function base32Encode(string $bytes): string
    {
        $bits = '';
        foreach (str_split($bytes) as $byte) {
            $bits .= str_pad(decbin(ord($byte)), 8, '0', STR_PAD_LEFT);
        }

        $output = '';
        foreach (str_split($bits, 5) as $chunk) {
            $output .= self::BASE32_ALPHABET[bindec(str_pad($chunk, 5, '0'))];
        }

        return $output;
    }

    public static function base32Decode(string $encoded): string
    {
        $encoded = strtoupper(preg_replace('/[^A-Za-z2-7]/', '', $encoded));
        $bits = '';
        foreach (str_split($encoded) as $char) {
            $bits .= str_pad(decbin(strpos(self::BASE32_ALPHABET, $char)), 5, '0', STR_PAD_LEFT);
        }

        $output = '';
        foreach (str_split($bits, 8) as $byte) {
            if (strlen($byte) === 8) {
                $output .= chr(bindec($byte));
            }
        }

        return $output;
    }
}
