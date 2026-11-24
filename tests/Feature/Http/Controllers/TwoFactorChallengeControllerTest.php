<?php

namespace Tests\Feature\Http\Controllers;

use App\Http\Controllers\TwoFactorChallengeController;
use App\Models\User;
use App\Services\TwoFactorAuthenticator;
use Illuminate\Foundation\Testing\LazilyRefreshDatabase;
use Tests\TestCase;

class TwoFactorChallengeControllerTest extends TestCase
{
    use LazilyRefreshDatabase;

    protected const SECRET = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';

    protected function userWithTwoFactor(array $recoveryCodes = ['aaaaa-bbbbb']): User
    {
        return User::factory()->withTwoFactor(self::SECRET, $recoveryCodes)->create(['email' => 'ops@example.com']);
    }

    protected function currentCode(): string
    {
        return app(TwoFactorAuthenticator::class)->codeAt(self::SECRET, now()->getTimestamp());
    }

    protected function submitPassword(): void
    {
        $this->post('/login', ['username' => 'ops@example.com', 'password' => 'password'])
            ->assertRedirect(route('two-factor.challenge'));
    }

    public function test_password_alone_does_not_sign_in_a_2fa_user(): void
    {
        $this->userWithTwoFactor();

        $this->submitPassword();

        $this->assertGuest();
        $this->get(route('dashboard'))->assertRedirect(route('login'));
    }

    public function test_valid_code_completes_sign_in(): void
    {
        $this->freezeTime();
        $user = $this->userWithTwoFactor();
        $this->submitPassword();

        $this->post(route('two-factor.challenge'), ['code' => $this->currentCode()])
            ->assertRedirect(route('dashboard'));

        $this->assertAuthenticatedAs($user);
        $this->assertDatabaseHas('audit_logs', ['action' => 'auth.login', 'description' => 'Signed in (2FA)', 'user_id' => $user->id]);
    }

    public function test_same_code_cannot_be_replayed_for_a_second_sign_in(): void
    {
        $this->freezeTime();
        $this->userWithTwoFactor();
        $this->submitPassword();
        $code = $this->currentCode();
        $this->post(route('two-factor.challenge'), ['code' => $code]);
        $this->post(route('logout'));

        $this->submitPassword();
        $response = $this->post(route('two-factor.challenge'), ['code' => $code]);

        $response->assertSessionHasErrors(['code' => 'The authentication code is invalid.']);
        $this->assertGuest();
    }

    public function test_recovery_code_signs_in_once(): void
    {
        $user = $this->userWithTwoFactor(['aaaaa-bbbbb', 'ccccc-ddddd']);
        $this->submitPassword();

        $this->post(route('two-factor.challenge'), ['recovery_code' => 'aaaaa-bbbbb'])->assertRedirect(route('dashboard'));
        $this->assertAuthenticatedAs($user);
        $this->assertCount(1, $user->fresh()->two_factor_recovery_codes);

        $this->post(route('logout'));
        $this->submitPassword();
        $this->post(route('two-factor.challenge'), ['recovery_code' => 'aaaaa-bbbbb'])
            ->assertSessionHasErrors(['code' => 'The recovery code is invalid or was already used.']);
        $this->assertGuest();
    }

    public function test_challenge_expires_after_five_minutes(): void
    {
        $this->freezeTime();
        $this->userWithTwoFactor();
        $this->submitPassword();

        $this->travel(6)->minutes();

        $this->post(route('two-factor.challenge'), ['code' => $this->currentCode()])
            ->assertRedirect(route('login'));
        $this->assertGuest();
    }

    public function test_account_is_locked_after_five_wrong_codes_even_with_a_fresh_password_login(): void
    {
        $this->freezeTime();
        $user = $this->userWithTwoFactor();
        $this->submitPassword();

        for ($attempt = 1; $attempt < TwoFactorChallengeController::MAX_FAILED_CODES; $attempt++) {
            $this->post(route('two-factor.challenge'), ['code' => '000000'])
                ->assertSessionHasErrors(['code' => 'The authentication code is invalid.']);
        }
        $this->post(route('two-factor.challenge'), ['code' => '000000'])
            ->assertRedirect(route('login'))
            ->assertSessionHasErrors(['username' => 'Too many invalid authentication codes. Try again in 15 minutes.']);

        // A new password login (other session, other address) does not reset the per-account count.
        $this->flushSession();
        $this->withServerVariables(['REMOTE_ADDR' => '198.51.100.20']);
        $this->submitPassword();
        $this->post(route('two-factor.challenge'), ['code' => $this->currentCode()])
            ->assertRedirect(route('login'));

        $this->assertGuest();
        $this->assertDatabaseHas('audit_logs', ['action' => 'auth.2fa_locked', 'user_id' => $user->id]);

        $this->travel(TwoFactorChallengeController::LOCKOUT_SECONDS + 1)->seconds();
        $this->submitPassword();
        $this->post(route('two-factor.challenge'), ['code' => $this->currentCode()])
            ->assertRedirect(route('dashboard'));
        $this->assertAuthenticatedAs($user);
    }

    public function test_challenge_page_without_pending_login_redirects_to_login(): void
    {
        $this->get(route('two-factor.challenge'))->assertRedirect(route('login'));
    }
}
