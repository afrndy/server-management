<?php

namespace App\Services;

use App\Jobs\ScanServer;
use App\Models\Server;
use Illuminate\Bus\UniqueLock;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;

/**
 * Cancels a server scan.
 *
 * - Still waiting in the queue: the job is removed and the scan ends at once.
 * - Running: a cancel flag is set; the scanner stops at the next stage boundary,
 *   before any result is saved.
 * - Stale (worker died): the leftover state is cleared at once.
 */
class ScanCanceller
{
    public function __construct(protected AuditLogger $audit) {}

    /**
     * @return 'cancelled'|'requested'|'idle'
     */
    public function cancel(Server $server): string
    {
        if (! in_array($server->scan_state, ['queued', 'running'], true)) {
            return 'idle';
        }

        $wasStale = ! $server->isScanInProgress();
        $removedFromQueue = $server->scan_state === 'queued' && $this->removePendingJobs($server) > 0;

        if ($removedFromQueue || $wasStale) {
            $this->releaseUniqueLock($server);
            $server->markScanState(null);
            $this->audit->log('server.scan_cancelled', $wasStale ? 'Cleared a stalled scan' : 'Cancelled a queued scan', $server);

            return 'cancelled';
        }

        // Running (or about to be picked up by a worker): the job stops itself at the next stage.
        $server->forceFill(['scan_cancel_requested_at' => now()])->saveQuietly();
        $this->audit->log('server.scan_cancel_requested', 'Requested to cancel the running scan', $server, ['stage' => $server->scan_step]);

        return 'requested';
    }

    /**
     * Delete this server's scan jobs that no worker has reserved yet.
     */
    protected function removePendingJobs(Server $server): int
    {
        $table = config('queue.connections.database.table', 'jobs');
        $serverMarker = 's:5:"class";s:'.strlen(Server::class).':"'.Server::class.'";s:2:"id";i:'.$server->getKey().';';

        $jobIds = DB::table($table)
            ->whereNull('reserved_at')
            ->get(['id', 'payload'])
            ->filter(function (object $job) use ($serverMarker): bool {
                $payload = json_decode($job->payload, true);

                return ($payload['displayName'] ?? null) === ScanServer::class
                    && str_contains($payload['data']['command'] ?? '', $serverMarker);
            })
            ->pluck('id');

        return $jobIds->isEmpty() ? 0 : DB::table($table)->whereIn('id', $jobIds)->whereNull('reserved_at')->delete();
    }

    /**
     * ScanServer is unique per server; free the lock so a new scan can be queued right away.
     */
    protected function releaseUniqueLock(Server $server): void
    {
        (new UniqueLock(Cache::store()))->release(new ScanServer($server));
    }
}
