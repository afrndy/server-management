<?php

namespace Tests\Feature\Http\Controllers;

use App\Jobs\ScanServer;
use App\Models\AuditLog;
use App\Models\Server;
use App\Models\User;
use App\Services\QueueMonitor;
use Illuminate\Foundation\Testing\LazilyRefreshDatabase;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Queue;
use Tests\TestCase;

class ScanActivityControllerTest extends TestCase
{
    use LazilyRefreshDatabase;

    protected function viewer(): User
    {
        return User::factory()->role('viewer')->create();
    }

    public function test_guest_is_redirected_to_login(): void
    {
        $this->get(route('scan-activity.index'))->assertRedirect(route('login'));
        $this->get(route('scan-activity.feed'))->assertRedirect(route('login'));
    }

    public function test_lists_running_queued_and_stalled_scans(): void
    {
        Server::factory()->create(['name' => 'web-running', 'scan_state' => 'running', 'scan_state_changed_at' => now()->subMinutes(2), 'scan_step' => 'config', 'scan_trigger' => 'manual', 'scan_requested_by' => 'Budi']);
        Server::factory()->create(['name' => 'db-queued', 'scan_state' => 'queued', 'scan_state_changed_at' => now(), 'scan_trigger' => 'scheduled']);
        Server::factory()->create(['name' => 'old-stuck', 'scan_state' => 'running', 'scan_state_changed_at' => now()->subHours(2)]);
        Server::factory()->create(['name' => 'idle-server']);

        $this->actingAs($this->viewer())->get(route('scan-activity.index'))
            ->assertOk()
            ->assertSeeInOrder(['old-stuck', 'Stalled', 'web-running', 'Scanning', 'Auditing full web server configuration &amp; TLS certificates', '(5/7)', 'Manual', 'by Budi', 'db-queued', 'Queued', 'Scheduled'], false)
            ->assertDontSee('idle-server');
    }

    public function test_warns_when_scans_wait_and_no_worker_is_running(): void
    {
        Server::factory()->create(['scan_state' => 'queued', 'scan_state_changed_at' => now()]);

        $this->actingAs($this->viewer())->get(route('scan-activity.index'))
            ->assertSee('Not running')
            ->assertSee('Scans are waiting but no queue worker is running.');
    }

    public function test_worker_with_recent_heartbeat_is_online_without_warning(): void
    {
        Cache::forever(QueueMonitor::HEARTBEAT_KEY, now()->subSeconds(5)->getTimestamp());
        Server::factory()->create(['scan_state' => 'queued', 'scan_state_changed_at' => now()]);

        $this->actingAs($this->viewer())->get(route('scan-activity.index'))
            ->assertSee('Online (idle)')
            ->assertDontSee('Scans are waiting but no queue worker is running.');
    }

    public function test_recent_scans_show_outcome_scores_duration_and_error(): void
    {
        $server = Server::factory()->create(['name' => 'web-01']);
        AuditLog::factory()->create([
            'action' => 'server.scan_completed', 'description' => 'Scan completed (manual)', 'server_id' => $server->id, 'server_name' => 'web-01', 'user_name' => 'Budi',
            'metadata' => ['trigger' => 'manual', 'performance_score' => 88, 'security_score' => 71, 'root_access' => 'sudo', 'duration_seconds' => 95],
        ]);
        AuditLog::factory()->create([
            'action' => 'server.scan_failed', 'description' => 'Scan failed (scheduled): SSH connection refused', 'server_id' => $server->id, 'server_name' => 'web-01', 'user_name' => null,
            'metadata' => ['trigger' => 'scheduled', 'duration_seconds' => 4],
        ]);
        AuditLog::factory()->create(['action' => 'auth.login', 'description' => 'unrelated-login-entry']);

        $this->actingAs($this->viewer())->get(route('scan-activity.index'))
            ->assertSeeInOrder(['Failed', 'SSH connection refused', '4s', 'Scheduled', 'Completed', '88', '71', '1m 35s', 'Manual', 'by Budi'])
            ->assertDontSee('unrelated-login-entry');
    }

    public function test_operator_gets_cancel_and_clear_buttons_viewer_does_not(): void
    {
        $running = Server::factory()->create(['scan_state' => 'running', 'scan_state_changed_at' => now()]);
        $stalled = Server::factory()->create(['scan_state' => 'queued', 'scan_state_changed_at' => now()->subHours(2)]);
        Server::factory()->create(['scan_state' => 'running', 'scan_state_changed_at' => now(), 'scan_cancel_requested_at' => now()]);

        $this->actingAs(User::factory()->role('operator')->create())->get(route('scan-activity.index'))
            ->assertSee(route('servers.scan.cancel', $running))
            ->assertSee(route('servers.scan.cancel', $stalled))
            ->assertSee('Clear')
            ->assertSee('Cancelling…')
            ->assertSee('no queue worker picked it up');

        $this->actingAs($this->viewer())->get(route('scan-activity.index'))
            ->assertDontSee(route('servers.scan.cancel', $running));
    }

    public function test_feed_returns_only_the_activity_fragment(): void
    {
        Server::factory()->create(['name' => 'web-running', 'scan_state' => 'running', 'scan_state_changed_at' => now()]);

        $response = $this->actingAs($this->viewer())->get(route('scan-activity.feed'));

        $response->assertOk()->assertSee('web-running')->assertSee('Scans in Progress');
        $this->assertStringNotContainsString('<html', $response->getContent());
    }

    public function test_requested_scan_records_trigger_and_requester(): void
    {
        Queue::fake([ScanServer::class]);
        $operator = User::factory()->role('operator')->create(['name' => 'Sari']);
        $server = Server::factory()->create();

        $this->actingAs($operator)->post(route('servers.scan', $server));

        $server->refresh();
        $this->assertSame('manual', $server->scan_trigger);
        $this->assertSame('Sari', $server->scan_requested_by);
    }

    public function test_sidebar_shows_number_of_active_scans(): void
    {
        Server::factory()->count(2)->create(['scan_state' => 'running', 'scan_state_changed_at' => now()]);
        Server::factory()->create(['scan_state' => 'running', 'scan_state_changed_at' => now()->subHours(2)]);

        $this->actingAs($this->viewer())->get(route('dashboard'))
            ->assertSee('<span class="badge rounded-pill bg-info ms-auto" title="Scans queued or running">2</span>', false);
    }
}
