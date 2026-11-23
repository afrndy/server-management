<?php

namespace App\Console\Commands;

use App\Jobs\ScanServer;
use App\Models\Server;
use Illuminate\Console\Attributes\Description;
use Illuminate\Console\Attributes\Signature;
use Illuminate\Console\Command;

#[Signature('servers:scan-all')]
#[Description('Queue a background scan for every server (used by the scheduler)')]
class ScanAllServers extends Command
{
    /**
     * Execute the console command.
     */
    public function handle(): int
    {
        $queued = 0;
        $skipped = 0;

        Server::query()->orderBy('id')->each(function (Server $server) use (&$queued, &$skipped): void {
            if ($server->isScanInProgress()) {
                $skipped++;

                return;
            }

            $server->markScanState('queued', ['scan_trigger' => 'scheduled']);
            ScanServer::dispatch($server, null, 'scheduled');
            $queued++;
        });

        $this->info("Queued {$queued} scan(s); skipped {$skipped} already in progress.");

        return self::SUCCESS;
    }
}
