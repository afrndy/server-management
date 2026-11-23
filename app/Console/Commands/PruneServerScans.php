<?php

namespace App\Console\Commands;

use App\Models\ServerScan;
use Illuminate\Console\Attributes\Description;
use Illuminate\Console\Attributes\Signature;
use Illuminate\Console\Command;
use Illuminate\Database\Eloquent\Builder;

#[Signature('scans:prune')]
#[Description('Delete old scan history and drop bulky raw output (the latest scan per server is always kept)')]
class PruneServerScans extends Command
{
    /**
     * Execute the console command.
     */
    public function handle(): int
    {
        $scanDays = (int) config('monitoring.retention.scan_days');
        $rawDays = (int) config('monitoring.retention.raw_output_days');

        $deleted = $scanDays > 0
            ? $this->olderThan($scanDays)->delete()
            : 0;

        $trimmed = $rawDays > 0
            ? $this->olderThan($rawDays)->whereNotNull('raw_output')->update(['raw_output' => null])
            : 0;

        $this->info("Deleted {$deleted} old scan(s); removed raw output from {$trimmed} scan(s).");

        return self::SUCCESS;
    }

    /**
     * Scans older than N days, excluding each server's latest scan.
     *
     * @return Builder<ServerScan>
     */
    protected function olderThan(int $days): Builder
    {
        // Materialised on purpose: MySQL rejects DELETE/UPDATE with a subquery on the same table (error 1093).
        $latestIds = ServerScan::query()
            ->selectRaw('MAX(id) as id')
            ->groupBy('server_id')
            ->pluck('id')
            ->all();

        return ServerScan::query()
            ->where('scanned_at', '<', now()->subDays($days))
            ->whereNotIn('id', $latestIds);
    }
}
