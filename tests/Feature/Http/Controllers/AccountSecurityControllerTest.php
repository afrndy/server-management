<?php

namespace Tests\Feature\Http\Controllers;

use App\Models\User;
use App\Services\TwoFactorAuthenticator;
use Illuminate\Foundation\Testing\LazilyRefreshDatabase;
use Tests\TestCase;

class AccountSecurityControllerTest extends TestCase
{
    use LazilyRefreshDatabase;

    public function test_setup_is_completed_only_after_a_valid_code_and_shows_recovery_codes_once(): void
    {
        $this->freezeTime();
        $user = User::factory()->role('viewer')->create();
        $this->actingAs($user)->post(route('account.two-factor.enable'))->assertRedirect(route('account.security'));
        $secret = $user->fresh()->two_factor_secret;
        $this->assertFalse($user->fresh()->hasTwoFactorEnabled());

        $this->post(route('account.two-factor.confirm'), ['code' => '000000'])
            ->assertSessionHasErrors(['code' => 'That code is not valid. Check the time on your phone and try again.']);

        $code = app(TwoFactorAuthenticator::class)->codeAt($secret, now()->getTimestamp());
        $response = $this->post(route('account.two-factor.confirm'), ['code' => $code]);

        $response->assertSessionHas('two_factor_recovery_codes', fn (array $codes): bool => count($codes) === 8);
        $this->assertTrue($user->fresh()->hasTwoFactorEnabled());
        $this->assertDatabaseHas('audit_logs', ['action' => 'auth.2fa_enabled', 'user_id' => $user->id]);
    }

    public function test_secret_is_stored_encrypted(): void
    {
        $user = User::factory()->create();

        $this->actingAs($user)->post(route('account.two-factor.enable'));

        $user->refresh();
        $this->assertNotSame($user->two_factor_secret, $user->getRawOriginal('two_factor_secret'));
    }

    public function test_disabling_requires_current_password(): void
    {
        $this->freezeTime();
        $user = User::factory()->withTwoFactor()->create();
        $code = app(TwoFactorAuthenticator::class)->codeAt('JBSWY3DPEHPK3PXP', now()->getTimestamp());

        $this->actingAs($user)->delete(route('account.two-factor.disable'), ['password' => 'wrong-password', 'code' => $code])
            ->assertSessionHasErrors('password');
        $this->assertTrue($user->fresh()->hasTwoFactorEnabled());

        $this->delete(route('account.two-factor.disable'), ['password' => 'password', 'code' => $code]);
        $this->assertFalse($user->fresh()->hasTwoFactorEnabled());
    }

    public function test_disabling_also_requires_a_current_second_factor_code(): void
    {
        $this->freezeTime();
        $user = User::factory()->withTwoFactor()->create();

        $this->actingAs($user)->delete(route('account.two-factor.disable'), ['password' => 'password'])
            ->assertSessionHasErrors('code');
        $this->delete(route('account.two-factor.disable'), ['password' => 'password', 'code' => '000000'])
            ->assertSessionHasErrors('code');

        $this->assertTrue($user->fresh()->hasTwoFactorEnabled());
    }

    public function test_disabling_accepts_an_unused_recovery_code(): void
    {
        $user = User::factory()->withTwoFactor(recoveryCodes: ['abcde-fghij'])->create();

        $this->actingAs($user)->delete(route('account.two-factor.disable'), ['password' => 'password', 'code' => 'abcde-fghij'])
            ->assertSessionHasNoErrors();

        $this->assertFalse($user->fresh()->hasTwoFactorEnabled());
    }

    public function test_admin_can_reset_another_users_2fa(): void
    {
        $admin = User::factory()->create();
        $user = User::factory()->role('operator')->withTwoFactor()->create(['remember_token' => 'old-remember-token']);

        $this->actingAs($admin)->delete(route('users.two-factor.reset', $user))->assertRedirect();

        $this->assertFalse($user->fresh()->hasTwoFactorEnabled());
        $this->assertNotSame('old-remember-token', $user->fresh()->remember_token, 'A 2FA reset must sign the account out everywhere.');
        $this->assertDatabaseHas('audit_logs', ['action' => 'auth.2fa_reset_by_admin', 'user_id' => $admin->id]);
    }

    public function test_operator_cannot_reset_another_users_2fa(): void
    {
        $operator = User::factory()->role('operator')->create();
        $user = User::factory()->role('operator')->withTwoFactor()->create();

        $this->actingAs($operator)->delete(route('users.two-factor.reset', $user))->assertForbidden();

        $this->assertTrue($user->fresh()->hasTwoFactorEnabled());
    }
}
