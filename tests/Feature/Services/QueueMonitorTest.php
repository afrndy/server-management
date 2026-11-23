<?php

namespace Tests\Feature\Services;

use App\Models\Server;
use App\Services\QueueMonitor;
use Illuminate\Foundation\Testing\LazilyRefreshDatabase;
use Illuminate\Queue\Events\Looping;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Tests\TestCase;

class QueueMonitorTest extends TestCase
{
    use LazilyRefreshDatabase;

    public function test_worker_loop_records_a_heartbeat(): void
    {
        $this->freezeSecond();

        event(new Looping('database', 'default'));

        $this->assertSame(now()->getTimestamp(), Cache::get(QueueMonitor::HEARTBEAT_KEY));
    }

    public function test_heartbeat_writes_are_throttled(): void
    {
        $this->freezeSecond();
        $monitor = app(QueueMonitor::class);
        $monitor->heartbeat();
        $first = now()->getTimestamp();

        $this->travel(5)->seconds();
        $monitor->heartbeat();
        $this->assertSame($first, Cache::get(QueueMonitor::HEARTBEAT_KEY));

        $this->travel(6)->seconds();
        $monitor->heartbeat();
        $this->assertSame(now()->getTimestamp(), Cache::get(QueueMonitor::HEARTBEAT_KEY));
    }

    public function test_worker_is_offline_without_a_recent_heartbeat(): void
    {
        Cache::forever(QueueMonitor::HEARTBEAT_KEY, now()->subMinutes(5)->getTimestamp());

        $this->assertSame('offline', app(QueueMonitor::class)->snapshot()['worker']);
    }

    public function test_worker_running_a_long_scan_counts_as_busy_even_without_heartbeat(): void
    {
        Server::factory()->create(['scan_state' => 'running', 'scan_state_changed_at' => now()->subMinutes(3)]);

        $this->assertSame('busy', app(QueueMonitor::class)->snapshot()['worker']);
    }

    public function test_counts_pending_and_failed_jobs(): void
    {
        $this->freezeSecond();
        DB::table('jobs')->insert([
            ['queue' => 'default', 'payload' => '{}', 'attempts' => 0, 'reserved_at' => null, 'available_at' => now()->getTimestamp(), 'created_at' => now()->subMinutes(10)->getTimestamp()],
            ['queue' => 'default', 'payload' => '{}', 'attempts' => 1, 'reserved_at' => now()->getTimestamp(), 'available_at' => now()->getTimestamp(), 'created_at' => now()->getTimestamp()],
        ]);
        DB::table('failed_jobs')->insert(['uuid' => 'a1', 'connection' => 'database', 'queue' => 'default', 'payload' => '{}', 'exception' => 'boom', 'failed_at' => now()]);

        $snapshot = app(QueueMonitor::class)->snapshot();

        $this->assertSame(1, $snapshot['pending_jobs']);
        $this->assertTrue($snapshot['oldest_pending_at']->equalTo(now()->subMinutes(10)));
        $this->assertSame(1, $snapshot['failed_jobs']);
    }
}
