<?php

namespace Tests\Unit\Services;

use App\Services\TwoFactorAuthenticator;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

class TwoFactorAuthenticatorTest extends TestCase
{
    /**
     * RFC 6238 Appendix B SHA-1 seed "12345678901234567890" in base32.
     */
    protected const RFC_SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

    /**
     * RFC 6238 Appendix B vectors (8-digit values truncated to the 6 digits apps show).
     */
    #[TestWith([59, '287082'])]
    #[TestWith([1111111109, '081804'])]
    #[TestWith([1234567890, '005924'])]
    #[TestWith([2000000000, '279037'])]
    public function test_codes_match_rfc_6238_test_vectors(int $timestamp, string $expected): void
    {
        $this->assertSame($expected, (new TwoFactorAuthenticator)->codeAt(self::RFC_SECRET, $timestamp));
    }

    public function test_accepts_code_from_previous_step_for_clock_drift(): void
    {
        $totp = new TwoFactorAuthenticator;

        $this->assertSame(intdiv(1111111109, 30), $totp->verify(self::RFC_SECRET, '081804', null, 1111111109 + 30));
    }

    public function test_rejects_code_two_steps_old(): void
    {
        $this->assertNull((new TwoFactorAuthenticator)->verify(self::RFC_SECRET, '081804', null, 1111111109 + 60));
    }

    public function test_rejects_replay_of_already_used_step(): void
    {
        $step = intdiv(1111111109, 30);

        $this->assertNull((new TwoFactorAuthenticator)->verify(self::RFC_SECRET, '081804', $step, 1111111109));
    }

    #[TestWith(['12345'])]
    #[TestWith(['abcdef'])]
    #[TestWith([''])]
    public function test_rejects_malformed_codes(string $code): void
    {
        $this->assertNull((new TwoFactorAuthenticator)->verify(self::RFC_SECRET, $code, null, 1111111109));
    }

    public function test_base32_round_trips_and_matches_rfc_4648(): void
    {
        $this->assertSame(self::RFC_SECRET, TwoFactorAuthenticator::base32Encode('12345678901234567890'));
        $this->assertSame('12345678901234567890', TwoFactorAuthenticator::base32Decode(self::RFC_SECRET));
    }
}
