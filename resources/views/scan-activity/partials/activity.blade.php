@php
    $stepKeys = array_keys(\App\Models\Server::SCAN_STEPS);
    $triggerLabels = ['manual' => 'Manual', 'scheduled' => 'Scheduled', 'initial' => 'First scan after adding'];
    $workerStyles = [
        'online' => ['badge-soft-success', 'ri-checkbox-circle-line', 'Online (idle)'],
        'busy' => ['badge-soft-info', 'ri-loader-4-line', 'Online (scanning)'],
        'offline' => ['badge-soft-danger', 'ri-close-circle-line', 'Not running'],
    ];
    [$workerClass, $workerIcon, $workerLabel] = $workerStyles[$queue['worker']];
    $formatDuration = function (?int $seconds): string {
        if ($seconds === null) {
            return '—';
        }

        return $seconds >= 60 ? intdiv($seconds, 60).'m '.($seconds % 60).'s' : $seconds.'s';
    };
    $waitingScans = $activeScans->where('scan_state', 'queued')->count();
@endphp

<!-- Summary -->
<div class="row g-3 mb-4">
    <div class="col-md-3 col-sm-6">
        <div class="card border shadow-sm h-100 mb-0">
            <div class="card-body">
                <div class="fs-11 text-muted text-uppercase fw-semibold mb-2">Queue Worker</div>
                <span class="badge {{ $workerClass }} fs-13 px-2 py-1"><i class="{{ $workerIcon }} me-1"></i>{{ $workerLabel }}</span>
                <div class="fs-11 text-muted mt-2">
                    Last heartbeat: {{ $queue['last_seen']?->diffForHumans() ?? 'never' }}
                </div>
            </div>
        </div>
    </div>
    <div class="col-md-3 col-sm-6">
        <div class="card border shadow-sm h-100 mb-0">
            <div class="card-body">
                <div class="fs-11 text-muted text-uppercase fw-semibold mb-2">Scanning Now</div>
                <div class="fs-24 fw-bold text-primary">{{ $activeScans->where('scan_state', 'running')->count() }}</div>
            </div>
        </div>
    </div>
    <div class="col-md-3 col-sm-6">
        <div class="card border shadow-sm h-100 mb-0">
            <div class="card-body">
                <div class="fs-11 text-muted text-uppercase fw-semibold mb-2">Waiting in Queue</div>
                <div class="fs-24 fw-bold text-warning">{{ $waitingScans }}</div>
                @if($queue['oldest_pending_at'])
                    <div class="fs-11 text-muted">{{ $queue['pending_jobs'] }} queued job(s), oldest {{ $queue['oldest_pending_at']->diffForHumans() }}</div>
                @endif
            </div>
        </div>
    </div>
    <div class="col-md-3 col-sm-6">
        <div class="card border shadow-sm h-100 mb-0">
            <div class="card-body">
                <div class="fs-11 text-muted text-uppercase fw-semibold mb-2">Failed Jobs</div>
                <div class="fs-24 fw-bold {{ $queue['failed_jobs'] > 0 ? 'text-danger' : 'text-muted' }}">{{ $queue['failed_jobs'] }}</div>
                @if($queue['failed_jobs'] > 0)
                    <div class="fs-11 text-muted">Inspect with <code>php artisan queue:failed</code></div>
                @endif
            </div>
        </div>
    </div>
</div>

@if($queue['worker'] === 'offline' && ($waitingScans > 0 || $queue['pending_jobs'] > 0))
    <div class="alert alert-warning fs-13">
        <i class="ri-error-warning-line me-1"></i>
        <strong>Scans are waiting but no queue worker is running.</strong>
        Start the application with <code>start-app.bat</code>, or run
        <code>php artisan queue:work --timeout=660 --tries=1</code> in a separate terminal and keep it open.
        Waiting scans start as soon as the worker is up.
    </div>
@endif

<!-- Active scans -->
<div class="card shadow-sm border mb-4">
    <div class="card-header bg-white d-flex justify-content-between align-items-center">
        <h5 class="card-title text-dark mb-0">
            <i class="ri-radar-line text-primary"></i> Scans in Progress
        </h5>
        <span class="badge bg-light text-muted border">{{ $activeScans->count() }}</span>
    </div>
    <div class="card-body p-0">
        <div class="table-responsive">
            <table class="table table-custom table-hover align-middle mb-0">
                <thead>
                    <tr>
                        <th>Server</th>
                        <th>Status</th>
                        <th style="min-width: 260px;">Current Stage</th>
                        <th>Triggered By</th>
                        <th>Since</th>
                        @can('manage-servers')
                            <th class="text-end">Action</th>
                        @endcan
                    </tr>
                </thead>
                <tbody>
                    @forelse($activeScans as $activeServer)
                        @php
                            $isStale = ! $activeServer->isScanInProgress();
                            $isRunning = $activeServer->scan_state === 'running';
                            $stepIndex = array_search($activeServer->scan_step, $stepKeys, true);
                            $percent = $isRunning ? (int) round((($stepIndex === false ? 0 : $stepIndex) + 0.5) / count($stepKeys) * 100) : 0;
                        @endphp
                        <tr>
                            <td>
                                <a href="{{ route('servers.show', $activeServer) }}" class="fw-semibold">{{ $activeServer->name }}</a>
                                <div class="fs-11 text-muted font-monospace">{{ $activeServer->ip_address }}</div>
                            </td>
                            <td>
                                @if($isStale)
                                    <span class="badge badge-soft-danger"><i class="ri-alarm-warning-line"></i> Stalled</span>
                                @elseif($isRunning)
                                    <span class="badge badge-soft-info"><span class="spinner-border spinner-border-sm me-1" style="width: .65rem; height: .65rem;"></span> Scanning</span>
                                @else
                                    <span class="badge badge-soft-warning"><i class="ri-time-line"></i> Queued</span>
                                @endif
                            </td>
                            <td>
                                @if($isStale && $isRunning)
                                    <span class="fs-12 text-danger">No progress for over {{ \App\Models\Server::SCAN_STALE_AFTER_MINUTES }} minutes; the worker probably stopped mid-scan. A new scan can be started.</span>
                                @elseif($isStale)
                                    <span class="fs-12 text-danger">Still waiting after {{ \App\Models\Server::SCAN_STALE_AFTER_MINUTES }}+ minutes: no queue worker picked it up. It runs as soon as a worker starts.</span>
                                @elseif($isRunning)
                                    <div class="fs-12 text-dark mb-1">
                                        {{ \App\Models\Server::SCAN_STEPS[$activeServer->scan_step] ?? 'Starting...' }}
                                        @if($stepIndex !== false)
                                            <span class="text-muted">({{ $stepIndex + 1 }}/{{ count($stepKeys) }})</span>
                                        @endif
                                    </div>
                                    <div class="progress" style="height: 6px;">
                                        <div class="progress-bar progress-bar-striped progress-bar-animated" style="width: {{ $percent }}%;"></div>
                                    </div>
                                @else
                                    <span class="fs-12 text-muted">Waiting for the queue worker</span>
                                @endif
                            </td>
                            <td class="fs-13">
                                {{ $triggerLabels[$activeServer->scan_trigger] ?? 'Unknown' }}
                                @if($activeServer->scan_requested_by)
                                    <div class="fs-11 text-muted">by {{ $activeServer->scan_requested_by }}</div>
                                @endif
                            </td>
                            <td class="fs-12">
                                <div class="text-dark">{{ $activeServer->scan_state_changed_at?->format('H:i:s') }}</div>
                                <small class="text-muted">{{ $activeServer->scan_state_changed_at?->diffForHumans(['parts' => 2]) }}</small>
                            </td>
                            @can('manage-servers')
                                <td class="text-end">
                                    @if($activeServer->scan_cancel_requested_at && ! $isStale)
                                        <span class="badge bg-light text-secondary border"><span class="spinner-border spinner-border-sm me-1" style="width: .6rem; height: .6rem;"></span> Cancelling…</span>
                                    @else
                                        <form action="{{ route('servers.scan.cancel', $activeServer) }}" method="POST" class="d-inline"
                                              onsubmit="return confirm(@js(($isStale ? 'Clear the stalled scan of ' : 'Cancel the scan of ').$activeServer->name.'?'));">
                                            @csrf
                                            <button type="submit" class="btn btn-sm btn-outline-danger">
                                                <i class="ri-stop-circle-line"></i> {{ $isStale ? 'Clear' : 'Cancel' }}
                                            </button>
                                        </form>
                                    @endif
                                </td>
                            @endcan
                        </tr>
                    @empty
                        <tr>
                            <td colspan="6" class="text-center py-4 text-muted">
                                <i class="ri-checkbox-circle-line fs-24 d-block mb-1"></i>
                                No scans are queued or running.
                            </td>
                        </tr>
                    @endforelse
                </tbody>
            </table>
        </div>
    </div>
</div>

<!-- Recent scans -->
<div class="card shadow-sm border">
    <div class="card-header bg-white">
        <h5 class="card-title text-dark mb-0">
            <i class="ri-history-line text-success"></i> Recent Scans
        </h5>
    </div>
    <div class="card-body p-0">
        <div class="table-responsive">
            <table class="table table-custom table-hover align-middle mb-0">
                <thead>
                    <tr>
                        <th style="width: 160px;">Finished</th>
                        <th>Server</th>
                        <th>Result</th>
                        <th>Scores</th>
                        <th>Duration</th>
                        <th>Triggered By</th>
                    </tr>
                </thead>
                <tbody>
                    @forelse($recentScans as $log)
                        @php
                            $metadata = $log->metadata ?? [];
                            $trigger = $metadata['trigger'] ?? null;
                        @endphp
                        <tr>
                            <td class="fs-12">
                                <div class="text-dark">{{ $log->created_at->format('Y-m-d H:i:s') }}</div>
                                <small class="text-muted">{{ $log->created_at->diffForHumans() }}</small>
                            </td>
                            <td class="fs-13">
                                @if($log->server)
                                    <a href="{{ route('servers.show', $log->server) }}">{{ $log->server_name }}</a>
                                @else
                                    {{ $log->server_name ?? '—' }}
                                @endif
                            </td>
                            <td class="fs-12" style="max-width: 420px;">
                                @if($log->action === 'server.scan_completed')
                                    <span class="badge badge-soft-success"><i class="ri-checkbox-circle-line"></i> Completed</span>
                                    @if(($metadata['root_access'] ?? null) === 'none')
                                        <span class="badge bg-light text-muted border">no root</span>
                                    @endif
                                @elseif($log->action === 'server.scan_cancelled')
                                    <span class="badge bg-light text-secondary border"><i class="ri-stop-circle-line"></i> Cancelled</span>
                                    <div class="text-muted text-break mt-1">{{ $log->description }}</div>
                                @else
                                    <span class="badge badge-soft-danger"><i class="ri-close-circle-line"></i> {{ $log->action === 'security.host_key_mismatch' ? 'Host key changed' : 'Failed' }}</span>
                                    <div class="text-danger text-break mt-1">{{ \Illuminate\Support\Str::after($log->description, ': ') }}</div>
                                @endif
                            </td>
                            <td class="fs-12">
                                @if(isset($metadata['performance_score']))
                                    <div class="text-nowrap"><span class="text-muted">Performance</span> <span class="text-success fw-semibold">{{ $metadata['performance_score'] }}</span></div>
                                    <div class="text-nowrap"><span class="text-muted">Security</span> <span class="text-primary fw-semibold">{{ $metadata['security_score'] }}</span></div>
                                @else
                                    <span class="text-muted">—</span>
                                @endif
                            </td>
                            <td class="fs-12">{{ $formatDuration($metadata['duration_seconds'] ?? null) }}</td>
                            <td class="fs-13">
                                {{ $triggerLabels[$trigger] ?? '—' }}
                                @if($log->user_name)
                                    <div class="fs-11 text-muted">by {{ $log->user_name }}</div>
                                @endif
                            </td>
                        </tr>
                    @empty
                        <tr>
                            <td colspan="6" class="text-center py-4 text-muted">No scans have finished yet.</td>
                        </tr>
                    @endforelse
                </tbody>
            </table>
        </div>
    </div>
</div>
