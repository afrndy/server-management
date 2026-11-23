<?php

namespace Tests\Feature\Http\Controllers;

use App\Models\AuditLog;
use App\Models\User;
use Illuminate\Foundation\Testing\LazilyRefreshDatabase;
use Tests\TestCase;

class AuditLogControllerTest extends TestCase
{
    use LazilyRefreshDatabase;

    public function test_admin_sees_audit_entries(): void
    {
        $admin = User::factory()->create();
        AuditLog::factory()->create(['action' => 'terminal.command', 'description' => 'cat /etc/shadow']);

        $this->actingAs($admin)
            ->get(route('audit-logs.index'))
            ->assertOk()
            ->assertSee('terminal.command')
            ->assertSee('cat /etc/shadow');
    }

    public function test_operator_cannot_view_audit_log(): void
    {
        $operator = User::factory()->role('operator')->create();

        $this->actingAs($operator)->get(route('audit-logs.index'))->assertForbidden();
    }

    public function test_security_filter_shows_only_security_events(): void
    {
        $admin = User::factory()->create();
        AuditLog::factory()->create(['action' => 'security.host_key_mismatch', 'description' => 'key changed on web-01']);
        AuditLog::factory()->create(['action' => 'server.scan_requested', 'description' => 'routine scan of web-02']);

        $this->actingAs($admin)
            ->get(route('audit-logs.index', ['action' => 'security.*']))
            ->assertOk()
            ->assertSee('key changed on web-01')
            ->assertDontSee('routine scan of web-02');
    }
}
