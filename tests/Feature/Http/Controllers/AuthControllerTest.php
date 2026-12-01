<?php

namespace Tests\Feature\Http\Controllers;

use App\Models\User;
use Illuminate\Foundation\Testing\LazilyRefreshDatabase;
use Tests\TestCase;

class AuthControllerTest extends TestCase
{
    use LazilyRefreshDatabase;

    public function test_active_user_logs_in_and_is_redirected_to_dashboard(): void
    {
        $user = User::factory()->create(['email' => 'ops@example.com']);

        $response = $this->post('/login', ['username' => 'ops@example.com', 'password' => 'password']);

        $response->assertRedirect(route('dashboard'));
        $this->assertAuthenticatedAs($user);
    }

    public function test_inactive_user_is_rejected_with_deactivated_message(): void
    {
        User::factory()->inactive()->create(['email' => 'former@example.com']);

        $response = $this->post('/login', ['username' => 'former@example.com', 'password' => 'password']);

        $response->assertSessionHasErrors([
            'username' => 'Your account has been deactivated. Please contact an administrator.',
        ]);
        $this->assertGuest();
    }

    public function test_failed_login_is_recorded_in_audit_log(): void
    {
        $this->post('/login', ['username' => 'intruder@example.com', 'password' => 'guess']);

        $this->assertDatabaseHas('audit_logs', [
            'action' => 'auth.login_failed',
            'description' => "Failed login for 'intruder@example.com'",
            'user_id' => null,
        ]);
    }

    public function test_username_admin_does_not_fall_back_to_admin_at_admin_com_account(): void
    {
        User::factory()->create(['email' => 'admin@admin.com']);

        $response = $this->post('/login', ['username' => 'admin', 'password' => 'password']);

        $response->assertSessionHasErrors([
            'username' => 'The provided credentials do not match our records.',
        ]);
        $this->assertGuest();
    }

    public function test_login_returns_429_after_five_failed_attempts_within_a_minute(): void
    {
        User::factory()->create(['email' => 'ops@example.com']);

        for ($attempt = 1; $attempt <= 5; $attempt++) {
            $this->post('/login', ['username' => 'ops@example.com', 'password' => 'wrong'])
                ->assertRedirect();
        }

        $this->post('/login', ['username' => 'ops@example.com', 'password' => 'wrong'])
            ->assertTooManyRequests();
        $this->assertDatabaseHas('audit_logs', ['action' => 'security.rate_limited']);
    }

    public function test_remember_me_cookie_lasts_seven_days_not_four_hundred(): void
    {
        User::factory()->create(['email' => 'ops@example.com']);

        $response = $this->post('/login', ['username' => 'ops@example.com', 'password' => 'password', 'remember' => 'on']);

        $cookie = collect($response->headers->getCookies())->first(fn ($cookie): bool => str_starts_with($cookie->getName(), 'remember_web_'));
        $this->assertNotNull($cookie);
        $this->assertEqualsWithDelta(now()->addDays(7)->getTimestamp(), $cookie->getExpiresTime(), 60);
    }

    public function test_remember_me_is_not_checked_by_default(): void
    {
        $this->get(route('login'))->assertDontSee('id="remember" checked', false);
    }

    public function test_one_account_is_locked_after_twenty_attempts_even_from_different_addresses(): void
    {
        User::factory()->create(['email' => 'ops@example.com']);

        for ($attempt = 1; $attempt <= 20; $attempt++) {
            $this->withServerVariables(['REMOTE_ADDR' => "203.0.113.{$attempt}"])
                ->post('/login', ['username' => 'ops@example.com', 'password' => 'wrong'])
                ->assertRedirect();
        }

        $this->withServerVariables(['REMOTE_ADDR' => '203.0.113.99'])
            ->post('/login', ['username' => 'ops@example.com', 'password' => 'wrong'])
            ->assertTooManyRequests();

        $this->withServerVariables(['REMOTE_ADDR' => '203.0.113.99'])
            ->post('/login', ['username' => 'other@example.com', 'password' => 'wrong'])
            ->assertRedirect();
    }
}
