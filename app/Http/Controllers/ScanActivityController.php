<?php

namespace App\Http\Controllers;

use App\Models\AuditLog;
use App\Models\Server;
use App\Services\QueueMonitor;
use Illuminate\Database\Eloquent\Collection;
use Illuminate\View\View;

/**
 * Live overview of background scans: queue worker health, scans queued or
 * running right now, and the outcome of recent scans.
 */
class ScanActivityController extends Controller
{
    /**
     * Audit actions written when a scan job ends.
     */
    protected const FINISHED_SCAN_ACTIONS = ['server.scan_completed', 'server.scan_failed', 'security.host_key_mismatch'];

    protected const HISTORY_LIMIT = 25;

    public function __construct(protected QueueMonitor $queueMonitor) {}

    public function index(): View
    {
        return view('scan-activity.index', $this->activity());
    }

    /**
     * The same content as a fragment, polled by the page to refresh itself.
     */
    public function feed(): View
    {
        return view('scan-activity.partials.activity', $this->activity());
    }

    /**
     * @return array{queue: array, activeScans: Collection<int, Server>, recentScans: Collection<int, AuditLog>}
     */
    protected function activity(): array
    {
        return [
            'queue' => $this->queueMonitor->snapshot(),
            // Stale states are listed too (flagged), so a stuck scan is visible instead of vanishing.
            'activeScans' => Server::query()->whereIn('scan_state', ['queued', 'running'])->orderBy('scan_state_changed_at')->get(),
            'recentScans' => AuditLog::query()
                ->with('server')
                ->whereIn('action', self::FINISHED_SCAN_ACTIONS)
                ->latest('id')
                ->limit(self::HISTORY_LIMIT)
                ->get(),
        ];
    }
}
