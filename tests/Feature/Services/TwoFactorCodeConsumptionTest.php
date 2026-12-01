<?php

namespace Tests\Feature\Services;

use App\Models\User;
use App\Services\TwoFactorAuthenticator;
use Illuminate\Foundation\Testing\LazilyRefreshDatabase;
use Tests\TestCase;

class TwoFactorCodeConsumptionTest extends TestCase
{
    use LazilyRefreshDatabase;

    public function test_a_totp_code_is_accepted_once_even_from_a_stale_user_instance(): void
    {
        $this->freezeTime();
        $twoFactor = app(TwoFactorAuthenticator::class);
        $user = User::factory()->withTwoFactor()->create();
        $staleCopy = User::find($user->id);
        $code = $twoFactor->codeAt('JBSWY3DPEHPK3PXP', now()->getTimestamp());

        $this->assertSame('totp', $twoFactor->consumeCode($user, $code));
        // A parallel request that loaded the user before the first one saved must still be refused.
        $this->assertNull($twoFactor->consumeCode($staleCopy, $code));
    }

    public function test_a_recovery_code_is_accepted_once_even_from_a_stale_user_instance(): void
    {
        $twoFactor = app(TwoFactorAuthenticator::class);
        $user = User::factory()->withTwoFactor(recoveryCodes: ['abcde-fghij', 'klmno-pqrst'])->create();
        $staleCopy = User::find($user->id);

        $this->assertSame('recovery_code', $twoFactor->consumeCode($user, 'abcde-fghij'));
        $this->assertNull($twoFactor->consumeCode($staleCopy, 'abcde-fghij'));
        $this->assertCount(1, $user->fresh()->two_factor_recovery_codes);
    }

    public function test_user_without_2fa_never_passes(): void
    {
        $user = User::factory()->create();

        $this->assertNull(app(TwoFactorAuthenticator::class)->consumeCode($user, '123456'));
    }
}
