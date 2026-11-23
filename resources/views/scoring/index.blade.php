@extends('layouts.app')

@section('title', 'Server Scoring & Benchmarks')

@section('content')
<div class="container-fluid p-0">
    <!-- Page Title Box -->
    <div class="page-title-box">
        <div>
            <h4 class="mb-1 text-dark fw-bold">Server Scoring &amp; Health Index</h4>
            <p class="text-muted mb-0">Automated performance and security scorecards calculated from deep SSH configuration audits.</p>
        </div>
        <div class="d-flex align-items-center gap-2">
            <a href="{{ route('reports.fleet.csv') }}" class="btn btn-light border">
                <i class="ri-file-excel-2-line align-middle me-1"></i> Export CSV
            </a>
            @can('manage-servers')
            <a href="{{ route('servers.create') }}" class="btn btn-primary">
                <i class="ri-add-line align-middle me-1"></i> Add SSH Server
            </a>
            @endcan
        </div>
    </div>

    <!-- Fleet Scoring Metrics Cards -->
    <div class="row g-3 mb-4">
        <!-- Average Fleet Overall Score -->
        <div class="col-xl-3 col-md-6">
            <div class="card card-animate border shadow-sm h-100">
                <div class="card-body">
                    <div class="d-flex align-items-center justify-content-between mb-2">
                        <span class="text-uppercase fw-semibold text-muted fs-11">Fleet Overall Index</span>
                        <span class="badge {{ $avgOverallScore >= 80 ? 'badge-soft-success' : ($avgOverallScore >= 60 ? 'badge-soft-warning' : ($avgOverallScore > 0 ? 'badge-soft-danger' : 'badge-soft-secondary')) }}">
                            {{ $scannedCount > 0 ? ($avgOverallScore >= 80 ? 'Optimal' : ($avgOverallScore >= 60 ? 'Fair' : 'At Risk')) : 'No Data' }}
                        </span>
                    </div>
                    <div class="d-flex align-items-baseline gap-2">
                        <h3 class="mb-0 fw-bold {{ $avgOverallScore >= 80 ? 'text-success' : ($avgOverallScore >= 60 ? 'text-warning' : ($avgOverallScore > 0 ? 'text-danger' : 'text-dark')) }}">
                            {{ $avgOverallScore }}<span class="fs-14 fw-normal text-muted">/100</span>
                        </h3>
                    </div>
                    <div class="progress mt-3" style="height: 6px;">
                        <div class="progress-bar {{ $avgOverallScore >= 80 ? 'bg-success' : ($avgOverallScore >= 60 ? 'bg-warning' : ($avgOverallScore > 0 ? 'bg-danger' : 'bg-secondary')) }}" 
                             role="progressbar" 
                             style="width: {{ $avgOverallScore }}%;" 
                             aria-valuenow="{{ $avgOverallScore }}" 
                             aria-valuemin="0" 
                             aria-valuemax="100">
                        </div>
                    </div>
                    <div class="d-flex justify-content-between align-items-center mt-2 fs-12 text-muted">
                        <span>Combined Health</span>
                        <span>{{ $scannedCount }} of {{ $totalServers }} Scanned</span>
                    </div>
                </div>
            </div>
        </div>

        <!-- Fleet Performance Score -->
        <div class="col-xl-3 col-md-6">
            <div class="card card-animate border shadow-sm h-100">
                <div class="card-body">
                    <div class="d-flex align-items-center justify-content-between mb-2">
                        <span class="text-uppercase fw-semibold text-muted fs-11">Avg Speed &amp; Tuning</span>
                        <i class="ri-speed-up-line text-success fs-18"></i>
                    </div>
                    <div class="d-flex align-items-baseline gap-2">
                        <h3 class="mb-0 fw-bold text-success">
                            {{ $avgPerfScore }}<span class="fs-14 fw-normal text-muted">/100</span>
                        </h3>
                    </div>
                    <div class="progress mt-3" style="height: 6px;">
                        <div class="progress-bar bg-success" 
                             role="progressbar" 
                             style="width: {{ $avgPerfScore }}%;" 
                             aria-valuenow="{{ $avgPerfScore }}" 
                             aria-valuemin="0" 
                             aria-valuemax="100">
                        </div>
                    </div>
                    <div class="d-flex justify-content-between align-items-center mt-2 fs-12 text-muted">
                        <span>Nginx, Apache, PHP &amp; RAM</span>
                        <span>Speed Grade</span>
                    </div>
                </div>
            </div>
        </div>

        <!-- Fleet Security Score -->
        <div class="col-xl-3 col-md-6">
            <div class="card card-animate border shadow-sm h-100">
                <div class="card-body">
                    <div class="d-flex align-items-center justify-content-between mb-2">
                        <span class="text-uppercase fw-semibold text-muted fs-11">Avg Security Hardening</span>
                        <i class="ri-shield-keyhole-line text-primary fs-18"></i>
                    </div>
                    <div class="d-flex align-items-baseline gap-2">
                        <h3 class="mb-0 fw-bold text-primary">
                            {{ $avgSecScore }}<span class="fs-14 fw-normal text-muted">/100</span>
                        </h3>
                    </div>
                    <div class="progress mt-3" style="height: 6px;">
                        <div class="progress-bar bg-primary" 
                             role="progressbar" 
                             style="width: {{ $avgSecScore }}%;" 
                             aria-valuenow="{{ $avgSecScore }}" 
                             aria-valuemin="0" 
                             aria-valuemax="100">
                        </div>
                    </div>
                    <div class="d-flex justify-content-between align-items-center mt-2 fs-12 text-muted">
                        <span>SSH, Firewall, Fail2ban &amp; CVEs</span>
                        <span>Audit Grade</span>
                    </div>
                </div>
            </div>
        </div>

        <!-- Grade Distribution -->
        <div class="col-xl-3 col-md-6">
            <div class="card card-animate border shadow-sm h-100">
                <div class="card-body">
                    <div class="d-flex align-items-center justify-content-between mb-2">
                        <span class="text-uppercase fw-semibold text-muted fs-11">Grade Distribution</span>
                        <i class="ri-bar-chart-2-line text-info fs-18"></i>
                    </div>
                    <div class="d-flex align-items-center gap-1 flex-wrap mt-2">
                        <a href="{{ route('scoring.index', ['grade' => 'A']) }}" class="badge bg-success-subtle text-success border border-success-subtle p-2 text-decoration-none">
                            <strong>A/A+</strong>: {{ $countGradeA }}
                        </a>
                        <a href="{{ route('scoring.index', ['grade' => 'B']) }}" class="badge bg-info-subtle text-info border border-info-subtle p-2 text-decoration-none">
                            <strong>B</strong>: {{ $countGradeB }}
                        </a>
                        <a href="{{ route('scoring.index', ['grade' => 'C']) }}" class="badge bg-warning-subtle text-warning border border-warning-subtle p-2 text-decoration-none">
                            <strong>C</strong>: {{ $countGradeC }}
                        </a>
                        <a href="{{ route('scoring.index', ['grade' => 'D']) }}" class="badge bg-danger-subtle text-danger border border-danger-subtle p-2 text-decoration-none">
                            <strong>D</strong>: {{ $countGradeD }}
                        </a>
                    </div>
                    <div class="d-flex justify-content-between align-items-center mt-3 fs-12 text-muted">
                        <span>Total Monitored Nodes</span>
                        <strong class="text-dark">{{ $totalServers }} Servers</strong>
                    </div>
                </div>
            </div>
        </div>
    </div>

    <!-- Filter & Search Toolbar -->
    <div class="card shadow-sm border mb-4">
        <div class="card-body p-3">
            <form action="{{ route('scoring.index') }}" method="GET" class="row g-2 align-items-center">
                <!-- Search -->
                <div class="col-md-4">
                    <div class="input-group">
                        <span class="input-group-text bg-light border-end-0">
                            <i class="ri-search-line text-muted"></i>
                        </span>
                        <input type="text" name="search" class="form-control border-start-0" placeholder="Search server name, IP address, OS..." value="{{ request('search') }}">
                    </div>
                </div>

                <!-- Grade Filter -->
                <div class="col-md-2">
                    <select name="grade" class="form-select">
                        <option value="">All Letter Grades</option>
                        <option value="A" {{ request('grade') === 'A' ? 'selected' : '' }}>Grade A &amp; A+ (&ge; 80 pts)</option>
                        <option value="B" {{ request('grade') === 'B' ? 'selected' : '' }}>Grade B (70 - 79 pts)</option>
                        <option value="C" {{ request('grade') === 'C' ? 'selected' : '' }}>Grade C (55 - 69 pts)</option>
                        <option value="D" {{ request('grade') === 'D' ? 'selected' : '' }}>Grade D (&lt; 55 pts - Critical)</option>
                        <option value="UNSCANNED" {{ request('grade') === 'UNSCANNED' ? 'selected' : '' }}>Not Scanned Yet</option>
                    </select>
                </div>

                <!-- Web Server Filter -->
                <div class="col-md-2">
                    <select name="web_server" class="form-select">
                        <option value="">All Web Servers</option>
                        <option value="nginx" {{ request('web_server') === 'nginx' ? 'selected' : '' }}>Nginx</option>
                        <option value="apache" {{ request('web_server') === 'apache' ? 'selected' : '' }}>Apache</option>
                    </select>
                </div>

                <!-- Sort Order -->
                <div class="col-md-2">
                    <select name="sort" class="form-select">
                        <option value="lowest_score" {{ request('sort', 'lowest_score') === 'lowest_score' ? 'selected' : '' }}>Score: Lowest First (Urgent)</option>
                        <option value="highest_score" {{ request('sort') === 'highest_score' ? 'selected' : '' }}>Score: Highest First</option>
                        <option value="lowest_perf" {{ request('sort') === 'lowest_perf' ? 'selected' : '' }}>Performance: Lowest First</option>
                        <option value="lowest_sec" {{ request('sort') === 'lowest_sec' ? 'selected' : '' }}>Security: Lowest First</option>
                        <option value="name_asc" {{ request('sort') === 'name_asc' ? 'selected' : '' }}>Name: A &rarr; Z</option>
                    </select>
                </div>

                <!-- Actions -->
                <div class="col-md-2 text-md-end">
                    <button type="submit" class="btn btn-primary px-3">
                        <i class="ri-filter-2-line align-middle me-1"></i> Apply
                    </button>
                    @if(request()->hasAny(['search', 'grade', 'web_server', 'sort']))
                        <a href="{{ route('scoring.index') }}" class="btn btn-light border ms-1">Reset</a>
                    @endif
                </div>
            </form>
        </div>
    </div>

    <!-- Server Scoring Table -->
    <div class="card shadow-sm border">
        <div class="card-header bg-white d-flex justify-content-between align-items-center">
            <h5 class="card-title text-dark mb-0">
                <i class="ri-medal-fill text-primary me-1"></i> Server Fleet Scoring &amp; Audit Rankings
            </h5>
            <span class="badge bg-light text-muted border">Showing {{ $servers->count() }} of {{ $totalServers }} Servers</span>
        </div>
        <div class="card-body p-0">
            <div class="table-responsive">
                <table class="table table-custom table-hover align-middle mb-0">
                    <thead>
                        <tr>
                            <th style="min-width: 220px;">Server &amp; Host</th>
                            <th style="min-width: 140px;">Overall Grade</th>
                            <th style="min-width: 180px;">Speed &amp; Performance</th>
                            <th style="min-width: 180px;">Security &amp; SSH</th>
                            <th style="min-width: 180px;">Deductions / Audit Status</th>
                            <th style="min-width: 130px;">Last Scanned</th>
                            <th class="text-center" style="width: 140px;">Actions</th>
                        </tr>
                    </thead>
                    <tbody>
                        @forelse($servers as $server)
                            @php
                                $grade = $server->grade;
                                $overall = $server->overall_score;
                                $perf = $server->performance_score ?? 0;
                                $sec = $server->security_score ?? 0;
                                $audit = $server->auditBreakdown ?? ['performance' => [], 'security' => [], 'total_deductions' => 0];
                                $totalDeductions = $audit['total_deductions'] ?? 0;
                            @endphp
                            <tr>
                                <!-- Server & Host -->
                                <td>
                                    <div class="d-flex align-items-center gap-3">
                                        <div class="avatar-xs rounded bg-light border d-flex align-items-center justify-content-center text-primary fw-bold fs-14">
                                            @if($server->web_server_type === 'nginx')
                                                <i class="ri-server-fill text-success"></i>
                                            @elseif($server->web_server_type === 'apache')
                                                <i class="ri-server-fill text-danger"></i>
                                            @else
                                                <i class="ri-hard-drive-2-line text-primary"></i>
                                            @endif
                                        </div>
                                        <div>
                                            <a href="{{ route('scoring.show', $server) }}" class="fw-semibold text-dark text-decoration-none">
                                                {{ $server->name }}
                                            </a>
                                            <div class="fs-12 text-muted">
                                                <code>{{ $server->ip_address }}:{{ $server->ssh_port }}</code>
                                                &bull; <span class="badge bg-light text-muted border text-uppercase fs-10">{{ $server->web_server_type ?? 'Host' }}</span>
                                            </div>
                                        </div>
                                    </div>
                                </td>

                                <!-- Overall Grade & Score -->
                                <td>
                                    @if(!$server->last_scanned_at)
                                        <span class="badge badge-soft-secondary px-2 py-1 fs-12">
                                            <i class="ri-time-line me-1"></i> Not Scanned
                                        </span>
                                    @else
                                        <div class="d-flex align-items-center gap-2">
                                            <span class="badge {{ $grade['badge'] }} px-2 py-1 fs-13 fw-bold" style="min-width: 42px;">
                                                {{ $grade['grade'] }}
                                            </span>
                                            <div>
                                                <div class="fw-bold fs-13 {{ $grade['text_color'] }}">
                                                    {{ $overall }}/100
                                                </div>
                                                <small class="text-muted fs-11">{{ $grade['label'] }}</small>
                                            </div>
                                        </div>
                                    @endif
                                </td>

                                <!-- Speed & Performance Score -->
                                <td>
                                    @if(!$server->last_scanned_at)
                                        <span class="text-muted fs-12">&mdash;</span>
                                    @else
                                        <div class="d-flex justify-content-between align-items-center mb-1">
                                            <span class="fs-12 fw-medium text-dark">{{ $perf }}/100</span>
                                            <span class="fs-11 text-muted">{{ $perf >= 80 ? 'Optimal' : ($perf >= 60 ? 'Fair' : 'Slow') }}</span>
                                        </div>
                                        <div class="progress" style="height: 5px;">
                                            <div class="progress-bar {{ $perf >= 80 ? 'bg-success' : ($perf >= 60 ? 'bg-warning' : 'bg-danger') }}" 
                                                 style="width: {{ $perf }}%;"></div>
                                        </div>
                                        <div class="d-flex gap-2 mt-1 fs-11 text-muted">
                                            <span>RAM: {{ $server->ram_usage_percentage }}%</span>
                                            <span>Disk: {{ $server->disk_usage_percentage }}%</span>
                                        </div>
                                    @endif
                                </td>

                                <!-- Security & SSH Score -->
                                <td>
                                    @if(!$server->last_scanned_at)
                                        <span class="text-muted fs-12">&mdash;</span>
                                    @else
                                        <div class="d-flex justify-content-between align-items-center mb-1">
                                            <span class="fs-12 fw-medium text-dark">{{ $sec }}/100</span>
                                            <span class="fs-11 text-muted">{{ $sec >= 80 ? 'Hardened' : ($sec >= 60 ? 'Moderate' : 'At Risk') }}</span>
                                        </div>
                                        <div class="progress" style="height: 5px;">
                                            <div class="progress-bar {{ $sec >= 80 ? 'bg-primary' : ($sec >= 60 ? 'bg-warning' : 'bg-danger') }}" 
                                                 style="width: {{ $sec }}%;"></div>
                                        </div>
                                        <div class="d-flex gap-2 mt-1 fs-11 text-muted">
                                            @php
                                                $secConfig = $server->latestScan->security_config ?? [];
                                            @endphp
                                            <span>FW: {{ !empty($secConfig['firewall_active']) ? 'Active' : 'Off' }}</span>
                                            <span>F2B: {{ !empty($secConfig['fail2ban_active']) ? 'Active' : 'Off' }}</span>
                                        </div>
                                    @endif
                                </td>

                                <!-- Deductions / Audit Status -->
                                <td>
                                    @if(!$server->last_scanned_at)
                                        <span class="badge bg-light text-muted border">Awaiting initial scan</span>
                                    @elseif($totalDeductions === 0)
                                        <span class="badge badge-soft-success px-2 py-1">
                                            <i class="ri-checkbox-circle-fill me-1"></i> Full Score (0 Penalties)
                                        </span>
                                    @else
                                        <button type="button" class="btn btn-sm btn-outline-danger py-0 px-2 fs-11" data-bs-toggle="modal" data-bs-target="#scoreModal{{ $server->id }}">
                                            <i class="ri-alert-line me-1"></i> -{{ $totalDeductions }} pts Deductions
                                        </button>
                                        @if($server->recommendations->count() > 0)
                                            <div class="mt-1">
                                                <a href="{{ route('recommendations.index', ['server_id' => $server->id]) }}" class="fs-11 text-decoration-none text-muted">
                                                    {{ $server->recommendations->count() }} actionable fix{{ $server->recommendations->count() > 1 ? 'es' : '' }} &rarr;
                                                </a>
                                            </div>
                                        @endif
                                    @endif
                                </td>

                                <!-- Last Scanned -->
                                <td>
                                    @if($server->last_scanned_at)
                                        <span class="fs-12 text-dark">{{ $server->last_scanned_at->diffForHumans() }}</span>
                                        <div class="fs-11 text-muted">{{ $server->last_scanned_at->format('M d, H:i') }}</div>
                                    @else
                                        <span class="badge badge-soft-secondary fs-11">Never</span>
                                    @endif
                                </td>

                                <!-- Actions -->
                                <td class="text-center">
                                    <div class="btn-group btn-group-sm">
                                        <!-- Score Details Modal Trigger -->
                                        @if($server->last_scanned_at)
                                            <button type="button" class="btn btn-light border" data-bs-toggle="modal" data-bs-target="#scoreModal{{ $server->id }}" title="View Scorecard &amp; Deductions">
                                                <i class="ri-file-chart-line text-primary"></i>
                                            </button>
                                        @endif

                                        <!-- Rescan Server via SSH -->
                                        @can('manage-servers')
                                        <form action="{{ route('servers.scan', $server) }}" method="POST" class="d-inline" data-server-name="{{ $server->name }}">
                                            @csrf
                                            <button type="submit" class="btn btn-light border" title="Scan Server Now (SSH)">
                                                <i class="ri-restart-line text-success"></i>
                                            </button>
                                        </form>
                                        @endcan

                                        <!-- Full Score Details Page -->
                                        <a href="{{ route('scoring.show', $server) }}" class="btn btn-light border" title="Dedicated Score Page">
                                            <i class="ri-arrow-right-s-line text-dark"></i>
                                        </a>
                                    </div>
                                </td>
                            </tr>

                            <!-- Score Audit Modal for this Server -->
                            @if($server->last_scanned_at)
                            <div class="modal fade" id="scoreModal{{ $server->id }}" tabindex="-1" aria-hidden="true">
                                <div class="modal-dialog modal-dialog-centered modal-lg">
                                    <div class="modal-content shadow">
                                        <div class="modal-header bg-light">
                                            <div class="d-flex align-items-center gap-2">
                                                <span class="badge {{ $grade['badge'] }} fs-14 fw-bold px-2 py-1">
                                                    Grade {{ $grade['grade'] }}
                                                </span>
                                                <h5 class="modal-title text-dark fw-bold mb-0">
                                                    {{ $server->name }} &mdash; Scorecard Audit
                                                </h5>
                                            </div>
                                            <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button>
                                        </div>
                                        <div class="modal-body p-4">
                                            <!-- Top Summary Box -->
                                            <div class="row g-3 mb-4 text-center">
                                                <div class="col-4">
                                                    <div class="p-3 border rounded bg-light">
                                                        <span class="text-muted fs-11 text-uppercase fw-semibold d-block">Overall Score</span>
                                                        <h3 class="mb-0 fw-bold {{ $grade['text_color'] }}">{{ $overall }}/100</h3>
                                                        <small class="text-muted">{{ $grade['label'] }}</small>
                                                    </div>
                                                </div>
                                                <div class="col-4">
                                                    <div class="p-3 border rounded bg-light">
                                                        <span class="text-muted fs-11 text-uppercase fw-semibold d-block">Speed Score</span>
                                                        <h3 class="mb-0 fw-bold text-success">{{ $perf }}/100</h3>
                                                        <small class="text-muted">Nginx/Apache/PHP</small>
                                                    </div>
                                                </div>
                                                <div class="col-4">
                                                    <div class="p-3 border rounded bg-light">
                                                        <span class="text-muted fs-11 text-uppercase fw-semibold d-block">Security Score</span>
                                                        <h3 class="mb-0 fw-bold text-primary">{{ $sec }}/100</h3>
                                                        <small class="text-muted">SSH &amp; Hardening</small>
                                                    </div>
                                                </div>
                                            </div>

                                            <!-- Audit Checklist: Performance & Tuning -->
                                            <div class="mb-4">
                                                <h6 class="fw-bold text-dark border-bottom pb-2 mb-3">
                                                    <i class="ri-speed-up-line text-success me-1"></i> Performance Audit Breakdown
                                                </h6>
                                                <div class="list-group list-group-flush border rounded">
                                                    @forelse($audit['performance'] as $check)
                                                        <div class="list-group-item d-flex justify-content-between align-items-start py-2 px-3">
                                                            <div class="d-flex align-items-center gap-2">
                                                                @if($check['penalty'] < 0)
                                                                    <i class="ri-close-circle-fill text-danger fs-16"></i>
                                                                @elseif(($check['status'] ?? null) === 'unknown')
                                                                    <i class="ri-question-fill text-secondary fs-16"></i>
                                                                @else
                                                                    <i class="ri-checkbox-circle-fill text-success fs-16"></i>
                                                                @endif
                                                                <div>
                                                                    <div class="fw-semibold text-dark fs-13">{{ $check['name'] }}</div>
                                                                    <div class="text-muted fs-12">{{ $check['detail'] }}</div>
                                                                </div>
                                                            </div>
                                                            <div>
                                                                @if($check['penalty'] < 0)
                                                                    <span class="badge bg-danger-subtle text-danger border border-danger-subtle fw-bold">
                                                                        {{ $check['penalty'] }} pts
                                                                    </span>
                                                                @elseif(($check['status'] ?? null) === 'unknown')
                                                                    <span class="badge bg-secondary-subtle text-secondary border border-secondary-subtle">
                                                                        Not verified
                                                                    </span>
                                                                @else
                                                                    <span class="badge bg-success-subtle text-success border border-success-subtle">
                                                                        Pass
                                                                    </span>
                                                                @endif
                                                            </div>
                                                        </div>
                                                    @empty
                                                        <div class="list-group-item text-muted fs-12">No performance rules recorded.</div>
                                                    @endforelse
                                                </div>
                                            </div>

                                            <!-- Audit Checklist: Security Hardening -->
                                            <div class="mb-3">
                                                <h6 class="fw-bold text-dark border-bottom pb-2 mb-3">
                                                    <i class="ri-shield-keyhole-line text-primary me-1"></i> Security Hardening Breakdown
                                                </h6>
                                                <div class="list-group list-group-flush border rounded">
                                                    @forelse($audit['security'] as $check)
                                                        <div class="list-group-item d-flex justify-content-between align-items-start py-2 px-3">
                                                            <div class="d-flex align-items-center gap-2">
                                                                @if($check['penalty'] < 0)
                                                                    <i class="ri-close-circle-fill text-danger fs-16"></i>
                                                                @elseif(($check['status'] ?? null) === 'unknown')
                                                                    <i class="ri-question-fill text-secondary fs-16"></i>
                                                                @else
                                                                    <i class="ri-checkbox-circle-fill text-success fs-16"></i>
                                                                @endif
                                                                <div>
                                                                    <div class="fw-semibold text-dark fs-13">{{ $check['name'] }}</div>
                                                                    <div class="text-muted fs-12">{{ $check['detail'] }}</div>
                                                                </div>
                                                            </div>
                                                            <div>
                                                                @if($check['penalty'] < 0)
                                                                    <span class="badge bg-danger-subtle text-danger border border-danger-subtle fw-bold">
                                                                        {{ $check['penalty'] }} pts
                                                                    </span>
                                                                @elseif(($check['status'] ?? null) === 'unknown')
                                                                    <span class="badge bg-secondary-subtle text-secondary border border-secondary-subtle">
                                                                        Not verified
                                                                    </span>
                                                                @else
                                                                    <span class="badge bg-success-subtle text-success border border-success-subtle">
                                                                        Pass
                                                                    </span>
                                                                @endif
                                                            </div>
                                                        </div>
                                                    @empty
                                                        <div class="list-group-item text-muted fs-12">No security rules recorded.</div>
                                                    @endforelse
                                                </div>
                                            </div>
                                        </div>
                                        <div class="modal-footer bg-light d-flex justify-content-between">
                                            <a href="{{ route('scoring.show', $server) }}" class="btn btn-outline-primary btn-sm">
                                                <i class="ri-external-link-line me-1"></i> View Dedicated Scorecard Page
                                            </a>
                                            <div class="d-flex gap-2">
                                                @can('manage-servers')
                                                <a href="{{ route('servers.generate-script', $server) }}" class="btn btn-warning btn-sm text-dark fw-semibold">
                                                    <i class="ri-terminal-box-line me-1"></i> Generate Fix Script
                                                </a>
                                                @endcan
                                                <button type="button" class="btn btn-secondary btn-sm" data-bs-dismiss="modal">Close</button>
                                            </div>
                                        </div>
                                    </div>
                                </div>
                            </div>
                            @endif

                        @empty
                            <tr>
                                <td colspan="7" class="text-center py-5 text-muted">
                                    <i class="ri-medal-line fs-36 mb-2 d-block text-secondary"></i>
                                    <h6 class="fw-bold text-dark">No Scored Servers Found</h6>
                                    <p class="fs-12 mb-3">Add servers or scan them via SSH to populate live performance and security scorecards.</p>
                                    @can('manage-servers')
                                    <a href="{{ route('servers.create') }}" class="btn btn-primary btn-sm">
                                        <i class="ri-add-line align-middle me-1"></i> Add First Server
                                    </a>
                                    @endcan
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
