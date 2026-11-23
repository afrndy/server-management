<?php

namespace Tests\Feature\Providers;

use App\Models\Server;
use App\Models\User;
use Illuminate\Foundation\Testing\LazilyRefreshDatabase;
use Illuminate\Support\Facades\Gate;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

class AppServiceProviderTest extends TestCase
{
    use LazilyRefreshDatabase;

    /**
     * @return array<string, array{string, bool, bool}>
     */
    public static function rolePermissionMatrix(): array
    {
        return [
            'admin' => ['admin', true, true],
            'operator' => ['operator', true, false],
            'viewer' => ['viewer', false, false],
            'unknown role' => ['guest', false, false],
        ];
    }

    #[DataProvider('rolePermissionMatrix')]
    public function test_role_grants_expected_abilities(string $role, bool $canManageServers, bool $canManageUsers): void
    {
        $user = User::factory()->role($role)->make();

        $this->assertSame($canManageServers, Gate::forUser($user)->allows('manage-servers'));
        $this->assertSame($canManageUsers, Gate::forUser($user)->allows('manage-users'));
    }

    public function test_viewer_cannot_run_terminal_commands(): void
    {
        $viewer = User::factory()->role('viewer')->create();
        $server = Server::factory()->create();

        $this->actingAs($viewer)
            ->postJson(route('servers.terminal', $server), ['command' => 'whoami'])
            ->assertForbidden();
    }

    public function test_viewer_cannot_open_add_server_form(): void
    {
        $viewer = User::factory()->role('viewer')->create();

        $this->actingAs($viewer)->get(route('servers.create'))->assertForbidden();
    }

    public function test_operator_cannot_open_user_management(): void
    {
        $operator = User::factory()->role('operator')->create();

        $this->actingAs($operator)->get(route('users.index'))->assertForbidden();
    }

    public function test_viewer_can_still_read_server_details(): void
    {
        $viewer = User::factory()->role('viewer')->create();
        $server = Server::factory()->create(['name' => 'readonly-node']);

        $this->actingAs($viewer)
            ->get(route('servers.show', $server))
            ->assertOk()
            ->assertSee('readonly-node')
            ->assertSee('Read-only access')
            ->assertDontSee('Interactive SSH Terminal');
    }
}
