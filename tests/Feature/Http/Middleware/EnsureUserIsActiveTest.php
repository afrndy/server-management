<?php

namespace Tests\Feature\Http\Middleware;

use App\Models\User;
use Illuminate\Foundation\Testing\LazilyRefreshDatabase;
use Tests\TestCase;

class EnsureUserIsActiveTest extends TestCase
{
    use LazilyRefreshDatabase;

    public function test_deactivated_user_with_open_session_is_logged_out_and_redirected_to_login(): void
    {
        $user = User::factory()->inactive()->create();

        $response = $this->actingAs($user)->get(route('servers.index'));

        $response->assertRedirect(route('login'));
        $response->assertSessionHasErrors([
            'username' => 'Your account has been deactivated. Please contact an administrator.',
        ]);
        $this->assertGuest();
    }

    public function test_active_user_keeps_access_to_protected_pages(): void
    {
        $user = User::factory()->role('viewer')->create();

        $this->actingAs($user)->get(route('servers.index'))->assertOk();

        $this->assertAuthenticatedAs($user);
    }
}
