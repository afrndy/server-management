@extends('layouts.app')

@section('title', 'Scorecard Audit - ' . $server->name)

@section('content')
@php
    $grade = $server->grade;
    $overall = $server->overall_score;
    $perf = $server->performance_score ?? 0;
    $sec = $server->security_score ?? 0;
    $totalDeductions = $audit['total_deductions'] ?? 0;
@endphp

<div class="container-fluid p-0">
    <!-- Page Title Box -->
    <div class="page-title-box">
        <div>
            <div class="d-flex align-items-center gap-2 mb-1">
                <a href="{{ route('scoring.index') }}" class="btn btn-sm btn-light border">
                    <i class="ri-arrow-left-line"></i>
                </a>
                <h4 class="mb-0 text-dark fw-bold">{{ $server->name }} &mdash; Audit Scorecard</h4>
                <span class="badge {{ $server->status === 'online' ? 'badge-soft-success' : 'badge-soft-danger' }}">
                    <span class="pulse-dot {{ $server->status === 'online' ? 'pulse-online' : 'pulse-offline' }}"></span>
                    {{ ucfirst($server->status) }}
                </span>
            </div>
            <p class="text-muted mb-0 fs-13">
                <code>{{ $server->ip_address }}:{{ $server->ssh_port }}</code> &bull; {{ $server->os_info ?? 'Linux' }} &bull; Web Server: <span class="text-uppercase fw-semibold">{{ $server->web_server_type ?? 'None' }}</span>
            </p>
        </div>
        <div class="d-flex align-items-center gap-2">
            <a href="{{ route('reports.server', $server) }}" target="_blank" rel="noopener" class="btn btn-light border">
                <i class="ri-printer-line align-middle me-1"></i> Report (PDF)
            </a>
            <a href="{{ route('reports.server.csv', $server) }}" class="btn btn-light border">
                <i class="ri-file-excel-2-line align-middle me-1"></i> CSV
            </a>
            @can('manage-servers')
            <a href="{{ route('servers.generate-script', $server) }}" class="btn btn-warning text-dark fw-semibold">
                <i class="ri-terminal-box-line align-middle me-1"></i> Remediation Script
            </a>
            <form action="{{ route('servers.scan', $server) }}" method="POST" class="d-inline">
                @csrf
                <button type="submit" class="btn btn-primary">
                    <i class="ri-restart-line align-middle me-1"></i> Rescan via SSH
                </button>
            </form>
            @endcan
        </div>
    </div>

    <!-- Main Score Banner -->
    <div class="card shadow-sm border mb-4">
        <div class="card-body p-4">
            <div class="row align-items-center g-4">
                <!-- Grade & Overall Score -->
                <div class="col-lg-4 text-center border-end">
                    <span class="text-uppercase fw-bold text-muted fs-11 tracking-wider d-block mb-2">Overall Fleet Rating</span>
                    <div class="d-inline-flex align-items-center justify-content-center rounded-circle shadow-sm mb-2" 
                         style="width: 100px; height: 100px; background-color: {{ $grade['bg_color'] }}; border: 3px solid {{ $grade['color'] ?? '#405189' }};">
                        <span class="fs-36 fw-bolder {{ $grade['text_color'] }}">{{ $grade['grade'] }}</span>
                    </div>
                    <h3 class="fw-bold mb-0 {{ $grade['text_color'] }}">{{ $overall }}<span class="fs-14 fw-normal text-muted">/100</span></h3>
                    <p class="text-muted fs-12 mb-0">{{ $grade['label'] }}</p>
                    @if($totalDeductions > 0)
                        <div class="mt-2">
                            <span class="badge bg-danger-subtle text-danger border border-danger-subtle">
                                -{{ $totalDeductions }} Total Penalty Points
                            </span>
                        </div>
                    @endif
                </div>

                <!-- Score Gauges -->
                <div class="col-lg-8">
                    <div class="row g-3">
                        <!-- Speed Gauge -->
                        <div class="col-md-6">
                            <div class="p-3 border rounded bg-light">
                                <div class="d-flex justify-content-between align-items-center mb-1">
                                    <span class="fw-semibold text-dark fs-13">
                                        <i class="ri-speed-up-line text-success me-1"></i> Speed &amp; Tuning Score
                                    </span>
                                    <span class="fw-bold text-success fs-15">{{ $perf }}/100</span>
                                </div>
                                <div class="progress mb-2" style="height: 8px;">
                                    <div class="progress-bar bg-success" style="width: {{ $perf }}%;"></div>
                                </div>
                                <div class="row g-2 fs-11 text-muted">
                                    <div class="col-6">RAM: <strong>{{ $server->ram_usage_percentage }}%</strong> ({{ $server->ram_used_mb }} MB)</div>
                                    <div class="col-6">Disk: <strong>{{ $server->disk_usage_percentage }}%</strong> ({{ $server->disk_used_gb }} GB)</div>
                                    <div class="col-6">CPU Cores: <strong>{{ $server->cpu_cores ?? 1 }}</strong></div>
                                    <div class="col-6">Load: <strong>{{ $server->load_average ?? 'N/A' }}</strong></div>
                                </div>
                            </div>
                        </div>

                        <!-- Security Gauge -->
                        <div class="col-md-6">
                            <div class="p-3 border rounded bg-light">
                                <div class="d-flex justify-content-between align-items-center mb-1">
                                    <span class="fw-semibold text-dark fs-13">
                                        <i class="ri-shield-keyhole-line text-primary me-1"></i> Security Hardening Score
                                    </span>
                                    <span class="fw-bold text-primary fs-15">{{ $sec }}/100</span>
                                </div>
                                <div class="progress mb-2" style="height: 8px;">
                                    <div class="progress-bar bg-primary" style="width: {{ $sec }}%;"></div>
                                </div>
                                @php
                                    $secConfig = $server->latestScan->security_config ?? [];
                                    $sshConfig = $server->latestScan->ssh_config ?? [];
                                @endphp
                                <div class="row g-2 fs-11 text-muted">
                                    <div class="col-6">Firewall: <strong class="{{ !empty($secConfig['firewall_active']) ? 'text-success' : 'text-danger' }}">{{ !empty($secConfig['firewall_active']) ? 'Active' : 'Disabled' }}</strong></div>
                                    <div class="col-6">Fail2ban: <strong class="{{ !empty($secConfig['fail2ban_active']) ? 'text-success' : 'text-danger' }}">{{ !empty($secConfig['fail2ban_active']) ? 'Running' : 'Stopped' }}</strong></div>
                                    <div class="col-6">Root SSH: <strong class="{{ ($sshConfig['permit_root_login'] ?? 'yes') === 'yes' ? 'text-danger' : 'text-success' }}">{{ ($sshConfig['permit_root_login'] ?? 'yes') === 'yes' ? 'Allowed' : 'Blocked' }}</strong></div>
                                    <div class="col-6">SSH Port: <strong>{{ $sshConfig['port'] ?? 22 }}</strong></div>
                                </div>
                            </div>
                        </div>
                    </div>

                    <div class="d-flex justify-content-between align-items-center mt-3 pt-2 border-top text-muted fs-12">
                        <span>Last scanned: <strong>{{ $server->last_scanned_at ? $server->last_scanned_at->format('d M Y, H:i:s') : 'Never' }}</strong></span>
                        <a href="{{ route('recommendations.index', ['server_id' => $server->id]) }}" class="text-primary fw-medium text-decoration-none">
                            View {{ $server->recommendations->count() }} Speed &amp; Security Recommendations &rarr;
                        </a>
                    </div>
                </div>
            </div>
        </div>
    </div>

    <!-- Audit Breakdowns: Side by Side -->
    <div class="row g-3 mb-4">
        <!-- Performance Audit Checklist -->
        <div class="col-lg-6">
            <div class="card shadow-sm border h-100">
                <div class="card-header bg-white d-flex justify-content-between align-items-center">
                    <h5 class="card-title text-dark mb-0">
                        <i class="ri-speed-up-line text-success me-1"></i> Performance &amp; Tuning Audit
                    </h5>
                    <span class="badge bg-success-subtle text-success border border-success-subtle">
                        {{ $perf }}/100
                    </span>
                </div>
                <div class="card-body p-0">
                    <div class="list-group list-group-flush">
                        @forelse($audit['performance'] as $check)
                            <div class="list-group-item d-flex justify-content-between align-items-start py-3 px-3">
                                <div class="d-flex align-items-start gap-2">
                                    <div class="mt-1">
                                        @if($check['penalty'] < 0)
                                            <i class="ri-close-circle-fill text-danger fs-18"></i>
                                        @elseif(($check['status'] ?? null) === 'unknown')
                                            <i class="ri-question-fill text-secondary fs-18"></i>
                                        @elseif(($check['status'] ?? null) === 'info')
                                            <i class="ri-information-fill text-info fs-18"></i>
                                        @else
                                            <i class="ri-checkbox-circle-fill text-success fs-18"></i>
                                        @endif
                                    </div>
                                    <div>
                                        <div class="fw-semibold text-dark fs-13">{{ $check['name'] }}</div>
                                        <p class="text-muted fs-12 mb-0">{{ $check['detail'] }}</p>
                                    </div>
                                </div>
                                <div class="text-end">
                                    @if($check['penalty'] < 0)
                                        <span class="badge bg-danger-subtle text-danger border border-danger-subtle fw-bold fs-11">
                                            {{ $check['penalty'] }} pts
                                        </span>
                                    @elseif(($check['status'] ?? null) === 'unknown')
                                        <span class="badge bg-secondary-subtle text-secondary border border-secondary-subtle fs-11">
                                            Not verified
                                        </span>
                                    @elseif(($check['status'] ?? null) === 'info')
                                        <span class="badge bg-info-subtle text-info border border-info-subtle fs-11">
                                            Advisory
                                        </span>
                                    @else
                                        <span class="badge bg-success-subtle text-success border border-success-subtle fs-11">
                                            Passed
                                        </span>
                                    @endif
                                </div>
                            </div>
                        @empty
                            <div class="p-4 text-center text-muted">
                                No performance audit records found. Run an SSH scan to inspect rules.
                            </div>
                        @endforelse
                    </div>
                </div>
            </div>
        </div>

        <!-- Security Hardening Audit Checklist -->
        <div class="col-lg-6">
            <div class="card shadow-sm border h-100">
                <div class="card-header bg-white d-flex justify-content-between align-items-center">
                    <h5 class="card-title text-dark mb-0">
                        <i class="ri-shield-keyhole-line text-primary me-1"></i> Security Hardening Audit
                    </h5>
                    <span class="badge bg-primary-subtle text-primary border border-primary-subtle">
                        {{ $sec }}/100
                    </span>
                </div>
                <div class="card-body p-0">
                    <div class="list-group list-group-flush">
                        @forelse($audit['security'] as $check)
                            <div class="list-group-item d-flex justify-content-between align-items-start py-3 px-3">
                                <div class="d-flex align-items-start gap-2">
                                    <div class="mt-1">
                                        @if($check['penalty'] < 0)
                                            <i class="ri-close-circle-fill text-danger fs-18"></i>
                                        @elseif(($check['status'] ?? null) === 'unknown')
                                            <i class="ri-question-fill text-secondary fs-18"></i>
                                        @elseif(($check['status'] ?? null) === 'info')
                                            <i class="ri-information-fill text-info fs-18"></i>
                                        @else
                                            <i class="ri-checkbox-circle-fill text-success fs-18"></i>
                                        @endif
                                    </div>
                                    <div>
                                        <div class="fw-semibold text-dark fs-13">{{ $check['name'] }}</div>
                                        <p class="text-muted fs-12 mb-0">{{ $check['detail'] }}</p>
                                    </div>
                                </div>
                                <div class="text-end">
                                    @if($check['penalty'] < 0)
                                        <span class="badge bg-danger-subtle text-danger border border-danger-subtle fw-bold fs-11">
                                            {{ $check['penalty'] }} pts
                                        </span>
                                    @elseif(($check['status'] ?? null) === 'unknown')
                                        <span class="badge bg-secondary-subtle text-secondary border border-secondary-subtle fs-11">
                                            Not verified
                                        </span>
                                    @elseif(($check['status'] ?? null) === 'info')
                                        <span class="badge bg-info-subtle text-info border border-info-subtle fs-11">
                                            Advisory
                                        </span>
                                    @else
                                        <span class="badge bg-success-subtle text-success border border-success-subtle fs-11">
                                            Passed
                                        </span>
                                    @endif
                                </div>
                            </div>
                        @empty
                            <div class="p-4 text-center text-muted">
                                No security audit records found. Run an SSH scan to inspect rules.
                            </div>
                        @endforelse
                    </div>
                </div>
            </div>
        </div>
    </div>

    <!-- Score Trend (table view of the same data is the history below) -->
    @if($trend->count() >= 2)
        <div class="card shadow-sm border mb-4">
            <div class="card-header bg-white d-flex justify-content-between align-items-center">
                <h5 class="card-title text-dark mb-0">
                    <i class="ri-line-chart-line text-muted me-1"></i> Score Trend
                </h5>
                <span class="badge bg-light text-muted border">Last {{ $trend->count() }} scans</span>
            </div>
            <div class="card-body">
                <div id="scoreTrendChart" style="min-height: 280px;"></div>
            </div>
        </div>
    @endif

    <!-- Scan History & Score Evolution -->
    <div class="card shadow-sm border">
        <div class="card-header bg-white d-flex justify-content-between align-items-center">
            <h5 class="card-title text-dark mb-0">
                <i class="ri-history-line text-muted me-1"></i> Scan History &amp; Score Progression
            </h5>
            <span class="badge bg-light text-muted border">Latest {{ $server->scans->count() }} Scans</span>
        </div>
        <div class="card-body p-0">
            <div class="table-responsive">
                <table class="table table-custom table-hover align-middle mb-0">
                    <thead>
                        <tr>
                            <th>Scan Timestamp</th>
                            <th>Overall Score</th>
                            <th>Speed Score</th>
                            <th>Security Score</th>
                            <th>Web Server</th>
                            <th>Status</th>
                        </tr>
                    </thead>
                    <tbody>
                        @forelse($server->scans as $historyScan)
                            @php
                                $histOverall = (int) round((($historyScan->performance_score ?? 0) + ($historyScan->security_score ?? 0)) / 2);
                            @endphp
                            <tr>
                                <td>
                                    <div class="fw-medium text-dark">{{ $historyScan->scanned_at ? $historyScan->scanned_at->format('d M Y, H:i:s') : 'N/A' }}</div>
                                    <small class="text-muted">{{ $historyScan->scanned_at ? $historyScan->scanned_at->diffForHumans() : '' }}</small>
                                </td>
                                <td>
                                    <span class="badge {{ $histOverall >= 80 ? 'badge-soft-success' : ($histOverall >= 60 ? 'badge-soft-warning' : 'badge-soft-danger') }} fs-12 px-2 py-1">
                                        {{ $histOverall }}/100
                                    </span>
                                </td>
                                <td>
                                    <span class="text-success fw-semibold">{{ $historyScan->performance_score }}/100</span>
                                </td>
                                <td>
                                    <span class="text-primary fw-semibold">{{ $historyScan->security_score }}/100</span>
                                </td>
                                <td>
                                    <span class="text-uppercase fs-11 text-muted">{{ $server->web_server_type ?? 'Host' }}</span>
                                </td>
                                <td>
                                    <span class="badge badge-soft-success">Completed</span>
                                </td>
                            </tr>
                        @empty
                            <tr>
                                <td colspan="6" class="text-center py-4 text-muted fs-12">
                                    No previous scans logged for this server yet.
                                </td>
                            </tr>
                        @endforelse
                    </tbody>
                </table>
            </div>
        </div>
    </div>
</div>
@endsection

@if($trend->count() >= 2)
@push('scripts')
<script>
    document.addEventListener('DOMContentLoaded', function () {
        const points = @json($trendPoints);

        const lastIndex = points.length - 1;
        const series = [
            {name: 'Performance', data: points.map(p => ({x: new Date(p.at).getTime(), y: p.performance}))},
            {name: 'Security', data: points.map(p => ({x: new Date(p.at).getTime(), y: p.security}))},
        ];

        new ApexCharts(document.getElementById('scoreTrendChart'), {
            series,
            chart: {type: 'line', height: 280, toolbar: {show: false}, zoom: {enabled: false}, fontFamily: 'inherit'},
            // Validated pair (light surface): teal = performance, indigo = security.
            colors: ['#078a78', '#4255c9'],
            stroke: {width: 2, curve: 'straight'},
            markers: {size: 4, strokeWidth: 2, strokeColors: '#ffffff', hover: {size: 6}},
            // Direct label on the latest point only; text in ink, not series color.
            dataLabels: {
                enabled: true,
                formatter: (value, {dataPointIndex}) => dataPointIndex === lastIndex ? value : '',
                offsetY: -8,
                background: {enabled: false},
                style: {fontSize: '11px', fontWeight: 600, colors: ['#495057']},
            },
            grid: {borderColor: '#eef0f3', strokeDashArray: 3, xaxis: {lines: {show: false}}},
            xaxis: {type: 'datetime', labels: {datetimeUTC: false, style: {colors: '#878a99'}}, axisBorder: {color: '#e9ebec'}, axisTicks: {show: false}},
            yaxis: {min: 0, max: 100, tickAmount: 4, labels: {style: {colors: '#878a99'}}},
            legend: {position: 'top', horizontalAlign: 'left', fontSize: '12px', markers: {size: 5}},
            tooltip: {shared: true, intersect: false, x: {format: 'dd MMM yyyy HH:mm'}, y: {formatter: v => v + ' / 100'}},
        }).render();
    });
</script>
@endpush
@endif
