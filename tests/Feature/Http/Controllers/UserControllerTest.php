<?php

namespace Tests\Feature\Http\Controllers;

use App\Models\User;
use Illuminate\Foundation\Testing\LazilyRefreshDatabase;
use Tests\TestCase;

class UserControllerTest extends TestCase
{
    use LazilyRefreshDatabase;

    public function test_admin_cannot_remove_own_admin_role(): void
    {
        $admin = User::factory()->create();

        $response = $this->actingAs($admin)
            ->from(route('users.edit', $admin))
            ->put(route('users.update', $admin), [
                'name' => $admin->name,
                'email' => $admin->email,
                'role' => 'viewer',
                'status' => 'active',
            ]);

        $response->assertRedirect(route('users.edit', $admin));
        $response->assertSessionHas('error', 'You cannot remove your own admin role or deactivate your own account.');
        $this->assertSame('admin', $admin->fresh()->role);
    }

    public function test_admin_cannot_deactivate_own_account(): void
    {
        $admin = User::factory()->create();

        $this->actingAs($admin)->put(route('users.update', $admin), [
            'name' => $admin->name,
            'email' => $admin->email,
            'role' => 'admin',
            'status' => 'inactive',
        ])->assertSessionHas('error');

        $this->assertSame('active', $admin->fresh()->status);
    }

    public function test_admin_can_change_another_users_role_and_status(): void
    {
        $admin = User::factory()->create();
        $other = User::factory()->role('operator')->create();

        $response = $this->actingAs($admin)->put(route('users.update', $other), [
            'name' => $other->name,
            'email' => $other->email,
            'role' => 'viewer',
            'status' => 'inactive',
        ]);

        $response->assertRedirect(route('users.index'));
        $other->refresh();
        $this->assertSame('viewer', $other->role);
        $this->assertSame('inactive', $other->status);
    }
}
