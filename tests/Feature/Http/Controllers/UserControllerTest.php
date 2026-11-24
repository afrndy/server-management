<?php

namespace Tests\Feature\Http\Controllers;

use App\Models\AuditLog;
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

    public function test_short_password_is_rejected_for_new_user(): void
    {
        $admin = User::factory()->create();

        $response = $this->actingAs($admin)->post(route('users.store'), [
            'name' => 'New Operator',
            'email' => 'ops@example.com',
            'role' => 'operator',
            'status' => 'active',
            'password' => 'abc123',
            'password_confirmation' => 'abc123',
        ]);

        $response->assertSessionHasErrors(['password' => 'The password field must be at least 10 characters.']);
        $this->assertDatabaseMissing('users', ['email' => 'ops@example.com']);
    }

    public function test_role_change_is_audited_with_old_and_new_role(): void
    {
        $admin = User::factory()->create();
        $other = User::factory()->role('viewer')->create();

        $this->actingAs($admin)->put(route('users.update', $other), [
            'name' => $other->name,
            'email' => $other->email,
            'role' => 'operator',
            'status' => 'active',
        ]);

        $log = AuditLog::where('action', 'user.updated')->sole();
        $this->assertSame(['from' => 'viewer', 'to' => 'operator'], $log->metadata['role']);
        $this->assertFalse($log->metadata['password_changed']);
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

    public function test_update_rejects_an_email_already_used_by_another_user(): void
    {
        $admin = User::factory()->create();
        $other = User::factory()->role('operator')->create();

        $response = $this->actingAs($admin)->put(route('users.update', $other), [
            'name' => $other->name,
            'email' => $admin->email,
            'role' => 'operator',
            'status' => 'active',
        ]);

        $response->assertSessionHasErrors(['email' => 'The email has already been taken.']);
        $this->assertNotSame($admin->email, $other->fresh()->email);
    }
}
