<?php

namespace Tests\Feature\Jobs;

use App\Exceptions\HostKeyMismatchException;
use App\Jobs\ScanServer;
use App\Models\AuditLog;
use App\Models\Server;
use App\Models\ServerScan;
use App\Models\User;
use App\Services\ServerScannerService;
use Exception;
use Illuminate\Foundation\Testing\LazilyRefreshDatabase;
use Mockery\MockInterface;
use Tests\TestCase;

class ScanServerTest extends TestCase
{
    use LazilyRefreshDatabase;

    public function test_successful_scan_is_audited_for_requesting_user_and_clears_scan_state(): void
    {
        $user = User::factory()->create(['name' => 'Budi']);
        $server = Server::factory()->create();
        $server->markScanState('queued');
        $scan = new ServerScan(['performance_score' => 90, 'security_score' => 70, 'privilege_method' => 'sudo']);
        $this->mock(ServerScannerService::class, fn (MockInterface $mock) => $mock->shouldReceive('scan')->once()->andReturn($scan));

        ScanServer::dispatchSync($server, $user->id, 'manual');

        $log = AuditLog::sole();
        $this->assertSame('server.scan_completed', $log->action);
        $this->assertSame('Budi', $log->user_name);
        $this->assertSame(['trigger' => 'manual', 'performance_score' => 90, 'security_score' => 70, 'root_access' => 'sudo'], $log->metadata);
        $this->assertNull($server->fresh()->scan_state);
    }

    public function test_failed_scan_is_audited_and_clears_scan_state(): void
    {
        $server = Server::factory()->create();
        $this->mock(ServerScannerService::class, fn (MockInterface $mock) => $mock->shouldReceive('scan')->andThrow(new Exception('Connection timed out')));

        ScanServer::dispatchSync($server, null, 'scheduled');

        $log = AuditLog::sole();
        $this->assertSame('server.scan_failed', $log->action);
        $this->assertStringContainsString('Connection timed out', $log->description);
        $this->assertNull($log->user_id);
        $this->assertFalse($server->fresh()->isScanInProgress());
    }

    public function test_changed_host_key_is_recorded_as_security_event(): void
    {
        $server = Server::factory()->create();
        $this->mock(ServerScannerService::class, fn (MockInterface $mock) => $mock->shouldReceive('scan')
            ->andThrow(new HostKeyMismatchException('10.0.0.5:22', 'SHA256:old', 'SHA256:new')));

        ScanServer::dispatchSync($server);

        $log = AuditLog::sole();
        $this->assertSame('security.host_key_mismatch', $log->action);
        $this->assertSame(['expected' => 'SHA256:old', 'actual' => 'SHA256:new'], $log->metadata);
    }

    public function test_stale_scan_state_does_not_block_new_scans(): void
    {
        $server = Server::factory()->create(['scan_state' => 'running', 'scan_state_changed_at' => now()->subHours(2)]);

        $this->assertFalse($server->isScanInProgress());
    }
}
