<?php

namespace Tests\Feature\Http\Middleware;

use App\Models\User;
use Illuminate\Foundation\Testing\LazilyRefreshDatabase;
use Tests\TestCase;

class EnsureAdminHasTwoFactorTest extends TestCase
{
    use LazilyRefreshDatabase;

    protected function setUp(): void
    {
        parent::setUp();

        config(['auth.require_admin_two_factor' => true]);
    }

    public function test_admin_without_2fa_is_sent_to_account_security(): void
    {
        $admin = User::factory()->role('admin')->create();

        $this->actingAs($admin)->get(route('dashboard'))->assertRedirect(route('account.security'));
        $this->actingAs($admin)->get(route('account.security'))->assertOk();
    }

    public function test_admin_without_2fa_gets_403_on_json_requests(): void
    {
        $admin = User::factory()->role('admin')->create();

        $this->actingAs($admin)->getJson(route('scan-activity.feed'))->assertForbidden();
    }

    public function test_admin_with_2fa_and_other_roles_pass(): void
    {
        $this->actingAs(User::factory()->role('admin')->withTwoFactor()->create())->get(route('dashboard'))->assertOk();
        $this->actingAs(User::factory()->role('operator')->create())->get(route('dashboard'))->assertOk();
        $this->actingAs(User::factory()->role('viewer')->create())->get(route('dashboard'))->assertOk();
    }

    public function test_requirement_can_be_turned_off(): void
    {
        config(['auth.require_admin_two_factor' => false]);

        $this->actingAs(User::factory()->role('admin')->create())->get(route('dashboard'))->assertOk();
    }
}
