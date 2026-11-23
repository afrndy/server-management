<?php

namespace App\Services;

use App\Models\Server;
use Carbon\Carbon;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;

/**
 * Tells whether a queue worker is alive and what is waiting in the (database) queue.
 *
 * The worker reports a heartbeat on every loop and before every job (wired in
 * AppServiceProvider), so "offline" means no worker process at all.
 */
class QueueMonitor
{
    public const HEARTBEAT_KEY = 'queue-worker:heartbeat';

    /**
     * Throttle for heartbeat writes: an idle worker loops every few seconds.
     */
    protected const HEARTBEAT_EVERY_SECONDS = 10;

    /**
     * No heartbeat for this long (and no scan running) means no worker.
     */
    public const OFFLINE_AFTER_SECONDS = 45;

    public function heartbeat(): void
    {
        $now = now()->getTimestamp();

        if ((int) Cache::get(self::HEARTBEAT_KEY, 0) <= $now - self::HEARTBEAT_EVERY_SECONDS) {
            Cache::forever(self::HEARTBEAT_KEY, $now);
        }
    }

    public function lastHeartbeat(): ?Carbon
    {
        $timestamp = (int) Cache::get(self::HEARTBEAT_KEY, 0);

        return $timestamp > 0 ? Carbon::createFromTimestamp($timestamp) : null;
    }

    /**
     * @return array{worker: 'online'|'busy'|'offline', last_seen: Carbon|null, pending_jobs: int, oldest_pending_at: Carbon|null, failed_jobs: int}
     */
    public function snapshot(): array
    {
        $lastSeen = $this->lastHeartbeat();

        // A worker busy with a long scan sends no heartbeat until the job ends.
        $scanRunning = Server::query()->scanInProgress(['running'])->exists();

        $worker = match (true) {
            $scanRunning => 'busy',
            $lastSeen !== null && $lastSeen->gt(now()->subSeconds(self::OFFLINE_AFTER_SECONDS)) => 'online',
            default => 'offline',
        };

        $oldestPending = DB::table('jobs')->whereNull('reserved_at')->min('created_at');

        return [
            'worker' => $worker,
            'last_seen' => $lastSeen,
            'pending_jobs' => DB::table('jobs')->whereNull('reserved_at')->count(),
            'oldest_pending_at' => $oldestPending ? Carbon::createFromTimestamp((int) $oldestPending) : null,
            'failed_jobs' => DB::table('failed_jobs')->count(),
        ];
    }
}
