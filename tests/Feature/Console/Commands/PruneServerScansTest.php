<?php

namespace Tests\Feature\Console\Commands;

use App\Models\Server;
use App\Models\ServerScan;
use Illuminate\Foundation\Testing\LazilyRefreshDatabase;
use Tests\TestCase;

class PruneServerScansTest extends TestCase
{
    use LazilyRefreshDatabase;

    protected function scanAgedDays(Server $server, int $days): ServerScan
    {
        return ServerScan::create([
            'server_id' => $server->id,
            'scanned_at' => now()->subDays($days),
            'raw_output' => ['uptime' => 'up 3 days'],
        ]);
    }

    public function test_deletes_old_scans_but_always_keeps_latest_scan_per_server(): void
    {
        config(['monitoring.retention.scan_days' => 90, 'monitoring.retention.raw_output_days' => 7]);
        $active = Server::factory()->create();
        $abandoned = Server::factory()->create();
        $expired = $this->scanAgedDays($active, 120);
        $recent = $this->scanAgedDays($active, 1);
        $onlyScanOfAbandonedServer = $this->scanAgedDays($abandoned, 400);

        $this->artisan('scans:prune')->assertSuccessful();

        $this->assertModelMissing($expired);
        $this->assertModelExists($recent);
        $this->assertModelExists($onlyScanOfAbandonedServer);
    }

    public function test_drops_raw_output_after_raw_retention_period(): void
    {
        config(['monitoring.retention.scan_days' => 90, 'monitoring.retention.raw_output_days' => 7]);
        $server = Server::factory()->create();
        $weekOld = $this->scanAgedDays($server, 10);
        $latest = $this->scanAgedDays($server, 0);

        $this->artisan('scans:prune')->assertSuccessful();

        $this->assertNull($weekOld->fresh()->raw_output);
        $this->assertNotNull($latest->fresh()->raw_output);
    }
}
