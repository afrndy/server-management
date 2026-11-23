<?php

namespace Tests\Feature\Services;

use App\Jobs\ScanServer;
use App\Models\Server;
use App\Services\ScanCanceller;
use Illuminate\Foundation\Testing\LazilyRefreshDatabase;
use Illuminate\Support\Facades\DB;
use Tests\TestCase;

class ScanCancellerTest extends TestCase
{
    use LazilyRefreshDatabase;

    protected function setUp(): void
    {
        parent::setUp();

        // Real database queue so pending jobs and unique locks behave as in production.
        config(['queue.default' => 'database']);
    }

    protected function queueScanFor(Server $server): void
    {
        $server->markScanState('queued', ['scan_trigger' => 'manual']);
        ScanServer::dispatch($server, null, 'manual');
    }

    public function test_queued_scan_is_removed_from_the_queue_and_ends_at_once(): void
    {
        $server = Server::factory()->create();
        $otherServer = Server::factory()->create();
        $this->queueScanFor($server);
        $this->queueScanFor($otherServer);
        $this->assertSame(2, DB::table('jobs')->count());

        $result = app(ScanCanceller::class)->cancel($server);

        $this->assertSame('cancelled', $result);
        $this->assertSame(1, DB::table('jobs')->count(), "Only this server's job is removed.");
        $this->assertNull($server->fresh()->scan_state);
        $this->assertSame('queued', $otherServer->fresh()->scan_state);
        $this->assertDatabaseHas('audit_logs', ['action' => 'server.scan_cancelled', 'server_id' => $server->id]);
    }

    public function test_cancelling_a_queued_scan_releases_the_unique_lock(): void
    {
        $server = Server::factory()->create();
        $this->queueScanFor($server);

        app(ScanCanceller::class)->cancel($server);
        ScanServer::dispatch($server, null, 'manual');

        $this->assertSame(1, DB::table('jobs')->count(), 'A new scan can be queued right after cancelling.');
    }

    public function test_running_scan_gets_a_cancel_request(): void
    {
        $server = Server::factory()->create(['scan_state' => 'running', 'scan_state_changed_at' => now(), 'scan_step' => 'config']);

        $result = app(ScanCanceller::class)->cancel($server);

        $this->assertSame('requested', $result);
        $server->refresh();
        $this->assertSame('running', $server->scan_state);
        $this->assertNotNull($server->scan_cancel_requested_at);
        $this->assertTrue($server->isScanCancelRequested());
        $this->assertDatabaseHas('audit_logs', ['action' => 'server.scan_cancel_requested', 'server_id' => $server->id]);
    }

    public function test_queued_scan_already_taken_by_a_worker_falls_back_to_a_cancel_request(): void
    {
        $server = Server::factory()->create();
        $this->queueScanFor($server);
        DB::table('jobs')->update(['reserved_at' => now()->getTimestamp()]);

        $this->assertSame('requested', app(ScanCanceller::class)->cancel($server));
        $this->assertSame(1, DB::table('jobs')->count());
    }

    public function test_stalled_scan_is_cleared_at_once(): void
    {
        $server = Server::factory()->create(['scan_state' => 'running', 'scan_state_changed_at' => now()->subHours(2)]);

        $this->assertSame('cancelled', app(ScanCanceller::class)->cancel($server));
        $this->assertNull($server->fresh()->scan_state);
    }

    public function test_idle_server_has_nothing_to_cancel(): void
    {
        $server = Server::factory()->create();

        $this->assertSame('idle', app(ScanCanceller::class)->cancel($server));
        $this->assertDatabaseCount('audit_logs', 0);
    }

    public function test_finishing_a_scan_clears_the_cancel_request(): void
    {
        $server = Server::factory()->create(['scan_state' => 'running', 'scan_state_changed_at' => now(), 'scan_cancel_requested_at' => now()]);

        $server->markScanState(null);

        $this->assertNull($server->fresh()->scan_cancel_requested_at);
    }
}
