<?php

namespace Tests\Feature\Console\Commands;

use App\Jobs\ScanServer;
use App\Models\Server;
use Illuminate\Foundation\Testing\LazilyRefreshDatabase;
use Illuminate\Support\Facades\Queue;
use Tests\TestCase;

class ScanAllServersTest extends TestCase
{
    use LazilyRefreshDatabase;

    public function test_queues_scheduled_scan_for_each_idle_server(): void
    {
        Queue::fake([ScanServer::class]);
        $idle = Server::factory()->create();
        $busy = Server::factory()->create(['scan_state' => 'running', 'scan_state_changed_at' => now()]);

        $this->artisan('servers:scan-all')
            ->expectsOutput('Queued 1 scan(s); skipped 1 already in progress.')
            ->assertSuccessful();

        Queue::assertPushed(ScanServer::class, 1);
        Queue::assertPushed(ScanServer::class, fn (ScanServer $job): bool => $job->server->is($idle)
            && $job->trigger === 'scheduled'
            && $job->requestedByUserId === null);
        $this->assertSame('queued', $idle->fresh()->scan_state);
        $this->assertSame('running', $busy->fresh()->scan_state);
    }
}
