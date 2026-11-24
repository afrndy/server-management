@extends('layouts.app')

@section('title', 'Dashboard Analytics - Velzon')

@section('content')
<div class="container-fluid p-0">
    <!-- Page Header & Welcome Banner -->
    <div class="row mb-3 pb-1">
        <div class="col-12">
            <div class="d-flex align-items-lg-center flex-lg-row flex-column justify-content-between">
                <div class="flex-grow-1">
                    <h4 class="fs-18 mb-1 fw-bold text-dark">Infrastructure Analytics Dashboard</h4>
                    <p class="text-muted mb-0">Deep scan of server configurations, Nginx, Apache, PHP, SSH, Security audit &amp; real-time log analysis.</p>
                </div>
                <div class="mt-3 mt-lg-0">
                    <div class="d-flex align-items-center gap-2">
                        <span class="badge bg-white text-muted border px-3 py-2 fw-medium">
                            <i class="ri-calendar-line text-primary me-1"></i> {{ now()->format('d M Y, H:i') }} UTC
                        </span>
                    </div>
                </div>
            </div>
        </div>
    </div>

    <!-- 4 Stats Cards (Velzon Analytics Widget Style) -->
    <div class="row">
        <!-- Total Servers -->
        <div class="col-xl-3 col-md-6">
            <div class="card card-animate">
                <div class="card-body">
                    <p class="text-uppercase fw-semibold text-muted text-truncate fs-12 mb-1">Total Monitored Servers</p>
                    <h4 class="fs-22 fw-bold ff-secondary mb-0 text-dark">{{ $totalServers }}</h4>
                    <div class="d-flex align-items-center gap-1 mt-2">
                        <span class="badge badge-soft-success fs-11">
                            <i class="ri-check-line align-middle"></i> {{ $onlineServers }} Active Online
                        </span>
                        <span class="text-muted fs-11 ms-1">Nodes</span>
                    </div>
                </div>
            </div>
        </div>

        <!-- Performance Score Average -->
        <div class="col-xl-3 col-md-6">
            <div class="card card-animate">
                <div class="card-body">
                    <p class="text-uppercase fw-semibold text-muted text-truncate fs-12 mb-1">Average Performance</p>
                    <h4 class="fs-22 fw-bold ff-secondary mb-0 {{ $totalServers == 0 ? 'text-muted' : ($avgPerfScore < 70 ? 'text-warning' : 'text-success') }}">
                        {{ $avgPerfScore }}<span class="fs-13 text-muted">/100</span>
                    </h4>
                    <div class="d-flex align-items-center gap-1 mt-2">
                        @if($totalServers == 0)
                            <span class="badge bg-light text-muted border fs-11">
                                <i class="ri-information-line align-middle"></i> No Data
                            </span>
                        @else
                            <span class="badge {{ $avgPerfScore >= 80 ? 'badge-soft-success' : 'badge-soft-warning' }} fs-11">
                                <i class="ri-speed-line align-middle"></i> {{ $avgPerfScore >= 80 ? 'Optimal' : 'Needs Tuning' }}
                            </span>
                        @endif
                        <span class="text-muted fs-11 ms-1">Speed Index</span>
                    </div>
                </div>
            </div>
        </div>

        <!-- Security Score Average -->
        <div class="col-xl-3 col-md-6">
            <div class="card card-animate">
                <div class="card-body">
                    <p class="text-uppercase fw-semibold text-muted text-truncate fs-12 mb-1">Security &amp; SSH Score</p>
                    <h4 class="fs-22 fw-bold ff-secondary mb-0 {{ $totalServers == 0 ? 'text-muted' : ($avgSecScore < 70 ? 'text-danger' : 'text-primary') }}">
                        {{ $avgSecScore }}<span class="fs-13 text-muted">/100</span>
                    </h4>
                    <div class="d-flex align-items-center gap-1 mt-2">
                        @if($totalServers == 0)
                            <span class="badge bg-light text-muted border fs-11">
                                <i class="ri-shield-line align-middle"></i> No Data
                            </span>
                        @else
                            <span class="badge {{ $avgSecScore >= 80 ? 'badge-soft-success' : 'badge-soft-danger' }} fs-11">
                                <i class="ri-shield-keyhole-line align-middle"></i> {{ $avgSecScore >= 80 ? 'Hardened' : 'Vulnerable' }}
                            </span>
                        @endif
                        <span class="text-muted fs-11 ms-1">Audit Score</span>
                    </div>
                </div>
            </div>
        </div>

        <!-- Critical Issues & Recommendations -->
        <div class="col-xl-3 col-md-6">
            <div class="card card-animate">
                <div class="card-body">
                    <p class="text-uppercase fw-semibold text-muted text-truncate fs-12 mb-1">Critical Issues</p>
                    <h4 class="fs-22 fw-bold ff-secondary mb-0 text-danger">{{ $criticalIssuesCount }}</h4>
                    <div class="d-flex align-items-center gap-1 mt-2">
                        <span class="badge badge-soft-danger fs-11">
                            <i class="ri-alarm-warning-line align-middle"></i> {{ $totalIssues }} Total Issues
                        </span>
                        <span class="text-muted fs-11 ms-1">Fix Scripts Ready</span>
                    </div>
                </div>
            </div>
        </div>
    </div>

    <!-- Charts & Analytics Section -->
    <div class="row">
        <!-- Server Performance Distribution Chart -->
        <div class="col-xl-8">
            <div class="card">
                <div class="card-header">
                    <h5 class="card-title">
                        <i class="ri-line-chart-line text-primary"></i> Server Speed &amp; Security Score Comparison
                    </h5>
                    <div class="d-flex align-items-center gap-2">
                        <span class="badge badge-soft-primary">Live Scan Engine</span>
                    </div>
                </div>
                <div class="card-body">
                    @if($totalServers > 0)
                        <div id="serverComparisonChart" style="min-height: 290px;"></div>
                    @else
                        <div class="text-center py-5 text-muted">
                            <i class="ri-bar-chart-box-line fs-48 mb-2 d-block"></i>
                            <p class="mb-0 fs-13">No servers to compare yet. Add your first server to display live analytics.</p>
                        </div>
                    @endif
                </div>
            </div>
        </div>

        <!-- Web Server & Infrastructure Breakdown -->
        <div class="col-xl-4">
            <div class="card">
                <div class="card-header">
                    <h5 class="card-title">
                        <i class="ri-pie-chart-line text-info"></i> Web Server Distribution
                    </h5>
                </div>
                <div class="card-body">
                    @if($totalServers > 0)
                        <div id="webServerDonutChart" style="min-height: 220px;"></div>
                        <div class="mt-3 pt-2 border-top">
                            <div class="d-flex justify-content-between align-items-center mb-2">
                                <span class="fs-12 text-muted"><i class="ri-checkbox-blank-circle-fill text-success fs-10 me-1"></i> Nginx Web Server</span>
                                <span class="fw-semibold fs-13">{{ $nginxCount }} Server(s)</span>
                            </div>
                            <div class="d-flex justify-content-between align-items-center mb-2">
                                <span class="fs-12 text-muted"><i class="ri-checkbox-blank-circle-fill text-danger fs-10 me-1"></i> Apache / httpd</span>
                                <span class="fw-semibold fs-13">{{ $apacheCount }} Server(s)</span>
                            </div>
                            <div class="d-flex justify-content-between align-items-center">
                                <span class="fs-12 text-muted"><i class="ri-checkbox-blank-circle-fill text-primary fs-10 me-1"></i> PHP-FPM / FastCGI</span>
                                <span class="fw-semibold fs-13">{{ $totalServers }} Instance(s)</span>
                            </div>
                        </div>
                    @else
                        <div class="text-center py-5 text-muted">
                            <i class="ri-pie-chart-line fs-48 mb-2 d-block"></i>
                            <p class="mb-0 fs-13">No web servers detected yet.</p>
                        </div>
                    @endif
                </div>
            </div>
        </div>
    </div>

    <!-- Actionable Bottlenecks & Recommendations Alert Row -->
    <div class="row">
        <div class="col-12">
            <div class="card">
                <div class="card-header d-flex justify-content-between align-items-center">
                    <div>
                        <h5 class="card-title text-danger">
                            <i class="ri-error-warning-fill"></i> Critical Recommendations: Speed Optimization &amp; Log Remediation
                        </h5>
                        <p class="text-muted fs-12 mb-0">Identified from server log analysis and deep configuration audits (Nginx, Apache, PHP, SSH).</p>
                    </div>
                    <a href="{{ route('recommendations.index') }}" class="btn btn-sm btn-outline-primary">
                        View All Recommendations ({{ $totalIssues }}) <i class="ri-arrow-right-line align-middle ms-1"></i>
                    </a>
                </div>
                <div class="card-body p-0">
                    <div class="table-responsive">
                        <table class="table table-custom table-hover align-middle mb-0">
                            <thead>
                                <tr>
                                    <th>Server</th>
                                    <th>Category</th>
                                    <th>Issue &amp; Recommendation</th>
                                    <th>Speed / Security Impact</th>
                                    <th>Current vs Target Value</th>
                                    <th class="text-center" style="width: 140px;">Action / Fix</th>
                                </tr>
                            </thead>
                            <tbody>
                                @forelse($criticalRecommendations as $rec)
                                    <tr>
                                        <td>
                                            <a href="{{ route('servers.show', $rec->server) }}" class="fw-semibold text-dark text-decoration-none">
                                                {{ $rec->server->name }}
                                            </a>
                                            <div class="text-muted fs-11 font-monospace">{{ $rec->server->ip_address }}</div>
                                        </td>
                                        <td>
                                            @if($rec->category === 'nginx')
                                                <span class="badge badge-soft-success"><i class="ri-global-line"></i> Nginx</span>
                                            @elseif($rec->category === 'apache')
                                                <span class="badge badge-soft-danger"><i class="ri-server-line"></i> Apache</span>
                                            @elseif($rec->category === 'php')
                                                <span class="badge badge-soft-primary"><i class="ri-code-s-slash-line"></i> PHP</span>
                                            @elseif($rec->category === 'security')
                                                <span class="badge badge-soft-warning"><i class="ri-shield-line"></i> Security</span>
                                            @elseif($rec->category === 'tls')
                                                <span class="badge badge-soft-warning"><i class="ri-lock-line"></i> TLS</span>
                                            @elseif($rec->category === 'hardening')
                                                <span class="badge badge-soft-warning"><i class="ri-shield-keyhole-line"></i> Hardening</span>
                                            @elseif($rec->category === 'database')
                                                <span class="badge badge-soft-secondary"><i class="ri-database-2-line"></i> Database</span>
                                            @elseif($rec->category === 'log_issue')
                                                <span class="badge badge-soft-danger"><i class="ri-alert-line"></i> Log Alert</span>
                                            @else
                                                <span class="badge badge-soft-info"><i class="ri-cpu-line"></i> Resource</span>
                                            @endif
                                        </td>
                                        <td>
                                            <div class="fw-semibold text-dark">{{ $rec->title }}</div>
                                            <small class="text-muted d-block text-truncate" style="max-width: 320px;">
                                                {{ $rec->description }}
                                            </small>
                                        </td>
                                        <td>
                                            <span class="text-success fs-12 fw-medium">
                                                <i class="ri-arrow-right-up-line"></i> {{ $rec->impact }}
                                            </span>
                                        </td>
                                        <td>
                                            <div class="fs-11">
                                                <span class="text-danger">Current:</span> <code class="text-muted">{{ Str::limit($rec->current_value, 24) }}</code><br>
                                                <span class="text-success">Optimal:</span> <strong class="text-dark">{{ Str::limit($rec->recommended_value, 26) }}</strong>
                                            </div>
                                        </td>
                                        <td class="text-center">
                                            @if($rec->fix_command)
                                                <button type="button" class="btn btn-sm btn-light border" data-copy="{{ $rec->fix_command }}" onclick="copyToClipboard(this.dataset.copy, this)" title="Copy Bash Fix Command">
                                                    <i class="ri-file-copy-line text-primary"></i> Copy Fix
                                                </button>
                                            @else
                                                <a href="{{ route('servers.show', $rec->server) }}" class="btn btn-sm btn-light border">
                                                    Details
                                                </a>
                                            @endif
                                        </td>
                                    </tr>
                                @empty
                                    <tr>
                                        <td colspan="6" class="text-center py-4 text-muted">
                                            <i class="ri-checkbox-circle-line text-success fs-28 d-block mb-1"></i>
                                            No critical bottlenecks! All server configurations and logs are running optimally.
                                        </td>
                                    </tr>
                                @endforelse
                            </tbody>
                        </table>
                    </div>
                </div>
            </div>
        </div>
    </div>

    <!-- Connected Server Fleet Table -->
    <div class="row">
        <div class="col-12">
            <div class="card">
                <div class="card-header d-flex justify-content-between align-items-center">
                    <h5 class="card-title">
                        <i class="ri-server-fill text-primary"></i> Managed Server Fleet
                    </h5>
                    @can('manage-servers')
                    <a href="{{ route('servers.create') }}" class="btn btn-sm btn-primary">
                        <i class="ri-add-line align-middle"></i> Add Server
                    </a>
                    @endcan
                </div>
                <div class="card-body p-0">
                    <div class="table-responsive">
                        <table class="table table-custom table-hover align-middle mb-0">
                            <thead>
                                <tr>
                                    <th>Server Name &amp; IP</th>
                                    <th>Operating System</th>
                                    <th>Web Server</th>
                                    <th>Resource Usage (RAM &amp; Disk)</th>
                                    <th>Performance</th>
                                    <th>Security</th>
                                    <th>Status</th>
                                    <th class="text-center">Quick Actions</th>
                                </tr>
                            </thead>
                            <tbody>
                                @forelse($servers as $srv)
                                    <tr>
                                        <td>
                                            <div class="d-flex align-items-center gap-2">
                                                <div class="avatar-xs rounded-2 bg-light text-primary d-flex align-items-center justify-content-center border">
                                                    <i class="ri-terminal-window-line fs-14"></i>
                                                </div>
                                                <div>
                                                    <a href="{{ route('servers.show', $srv) }}" class="fw-bold text-dark text-decoration-none">
                                                        {{ $srv->name }}
                                                    </a>
                                                    <div class="text-muted fs-11 font-monospace">
                                                        {{ $srv->ssh_username . '@' . $srv->ip_address . ':' . $srv->ssh_port }}
                                                    </div>
                                                </div>
                                            </div>
                                        </td>
                                        <td>
                                            <span class="badge bg-light text-dark border">
                                                <i class="ri-ubuntu-line text-danger me-1"></i> {{ $srv->os_info ?: 'Linux (Pending Scan)' }}
                                            </span>
                                            <div class="text-muted fs-11 mt-1">
                                                Uptime: {{ $srv->uptime ?: 'N/A' }}
                                            </div>
                                        </td>
                                        <td>
                                            @if($srv->web_server_type === 'nginx')
                                                <span class="badge badge-soft-success fs-12 px-2 py-1">
                                                    <i class="ri-server-line"></i> Nginx Active
                                                </span>
                                            @elseif($srv->web_server_type === 'apache')
                                                <span class="badge badge-soft-danger fs-12 px-2 py-1">
                                                    <i class="ri-global-line"></i> Apache Active
                                                </span>
                                            @elseif($srv->web_server_type === 'both')
                                                <span class="badge badge-soft-primary fs-12 px-2 py-1">
                                                    Nginx + Apache
                                                </span>
                                            @else
                                                <span class="badge bg-light text-muted border">None Detected</span>
                                            @endif
                                        </td>
                                        <td style="min-width: 170px;">
                                            <div class="mb-1 d-flex justify-content-between fs-11">
                                                <span>RAM:</span>
                                                <strong>{{ $srv->ram_used_mb }} / {{ $srv->ram_total_mb }} MB ({{ $srv->ram_usage_percentage }}%)</strong>
                                            </div>
                                            <div class="progress mb-2" style="height: 5px;">
                                                <div class="progress-bar {{ $srv->ram_usage_percentage > 85 ? 'bg-danger' : ($srv->ram_usage_percentage > 70 ? 'bg-warning' : 'bg-success') }}" 
                                                     role="progressbar" style="width: {{ $srv->ram_usage_percentage }}%;"></div>
                                            </div>

                                            <div class="d-flex justify-content-between fs-11">
                                                <span>Disk:</span>
                                                <strong>{{ $srv->disk_used_gb }} / {{ $srv->disk_total_gb }} GB ({{ $srv->disk_usage_percentage }}%)</strong>
                                            </div>
                                            <div class="progress" style="height: 5px;">
                                                <div class="progress-bar bg-info" role="progressbar" style="width: {{ $srv->disk_usage_percentage }}%;"></div>
                                            </div>
                                        </td>
                                        <td>
                                            <div class="d-flex align-items-center gap-2">
                                                <div class="fs-14 fw-bold {{ $srv->performance_score >= 80 ? 'text-success' : ($srv->performance_score >= 60 ? 'text-warning' : 'text-danger') }}">
                                                    {{ $srv->performance_score }}%
                                                </div>
                                            </div>
                                        </td>
                                        <td>
                                            <div class="fs-14 fw-bold {{ $srv->security_score >= 80 ? 'text-success' : ($srv->security_score >= 60 ? 'text-warning' : 'text-danger') }}">
                                                {{ $srv->security_score }}%
                                            </div>
                                        </td>
                                        <td>
                                            @if($srv->status === 'online')
                                                <span class="badge badge-soft-success">
                                                    <span class="pulse-dot pulse-online"></span> Online
                                                </span>
                                            @elseif($srv->status === 'error')
                                                <span class="badge badge-soft-danger">
                                                    <span class="pulse-dot pulse-offline"></span> Error
                                                </span>
                                            @else
                                                <span class="badge bg-light text-muted border">Pending</span>
                                            @endif
                                            @if($srv->isScanInProgress())
                                                <a href="{{ route('scan-activity.index') }}" class="badge badge-soft-info text-decoration-none d-inline-block mt-1">
                                                    <span class="spinner-border spinner-border-sm me-1" style="width: .6rem; height: .6rem;"></span>{{ $srv->scan_state === 'queued' ? 'Queued' : 'Scanning' }}
                                                </a>
                                            @endif
                                        </td>
                                        <td class="text-center">
                                            <div class="btn-group btn-group-sm">
                                                <a href="{{ route('servers.show', $srv) }}" class="btn btn-outline-primary bg-transparent" title="Open Details &amp; Analytics">
                                                    <i class="ri-eye-line"></i> Audit
                                                </a>
                                                @can('manage-servers')
                                                <form action="{{ route('servers.scan', $srv) }}" method="POST" class="d-inline" data-server-name="{{ $srv->name }}">
                                                    @csrf
                                                    <button type="submit" class="btn btn-outline-secondary bg-transparent" title="Scan Server Configuration Now" @disabled($srv->isScanInProgress())>
                                                        <i class="ri-refresh-line text-success"></i>
                                                    </button>
                                                </form>
                                                <a href="{{ route('servers.generate-script', $srv) }}" class="btn btn-outline-secondary bg-transparent" title="Download Shell Script Fix">
                                                    <i class="ri-terminal-box-line text-primary"></i>
                                                </a>
                                                @endcan
                                            </div>
                                        </td>
                                    </tr>
                                @empty
                                    <tr>
                                        <td colspan="8" class="text-center py-5 text-muted">
                                            <i class="ri-server-line fs-36 text-muted mb-2 d-block"></i>
                                            <h6 class="fw-bold">No Servers Connected Yet</h6>
                                            <p class="fs-12 mb-3">Add your first Linux server to start scanning configurations and monitoring logs.</p>
                                            @can('manage-servers')
                                            <a href="{{ route('servers.create') }}" class="btn btn-sm btn-primary">
                                                <i class="ri-add-line align-middle me-1"></i> Add Server Now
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
    </div>
</div>
@endsection

@push('scripts')
<script>
    document.addEventListener("DOMContentLoaded", function() {
        @if($totalServers > 0)
            // 1. ApexCharts: Performance & Security Comparison Chart
            const serverNames = @json($servers->pluck('name'));
            const perfScores = @json($servers->pluck('performance_score'));
            const secScores = @json($servers->pluck('security_score'));
            // ApexCharts writes tooltip titles with innerHTML; server names are typed by operators.
            const escapeChartText = (value) => String(value ?? '').replace(/[&<>"']/g, (char) => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[char]));

            const comparisonOptions = {
                series: [{
                    name: 'Speed & Optimization Score',
                    data: perfScores
                }, {
                    name: 'Security & Hardening Score',
                    data: secScores
                }],
                chart: {
                    type: 'bar',
                    height: 290,
                    toolbar: { show: false }
                },
                plotOptions: {
                    bar: {
                        horizontal: false,
                        columnWidth: '45%',
                        borderRadius: 4
                    },
                },
                dataLabels: { enabled: false },
                stroke: { show: true, width: 2, colors: ['transparent'] },
                colors: ['#0ab39c', '#405189'],
                xaxis: {
                    categories: serverNames,
                    tooltip: { formatter: escapeChartText },
                },
                yaxis: {
                    title: { text: 'Score (0 - 100)' },
                    max: 100
                },
                fill: { opacity: 1 },
                tooltip: {
                    x: { formatter: escapeChartText },
                    y: {
                        formatter: function (val) {
                            return val + " / 100";
                        }
                    }
                }
            };

            const comparisonChart = new ApexCharts(document.querySelector("#serverComparisonChart"), comparisonOptions);
            comparisonChart.render();

            // 2. ApexCharts: Web Server Donut Breakdown
            const donutOptions = {
                series: [{{ $nginxCount }}, {{ $apacheCount }}],
                chart: {
                    type: 'donut',
                    height: 230,
                },
                labels: ['Nginx', 'Apache / httpd'],
                colors: ['#0ab39c', '#f06548'],
                legend: { show: false },
                dataLabels: { enabled: true },
                plotOptions: {
                    pie: {
                        donut: {
                            size: '70%',
                            labels: {
                                show: true,
                                total: {
                                    show: true,
                                    label: 'Total Nodes',
                                    fontSize: '13px',
                                    color: '#878a99',
                                    formatter: function () {
                                        return '{{ $totalServers }}';
                                    }
                                }
                            }
                        }
                    }
                }
            };

            const donutChart = new ApexCharts(document.querySelector("#webServerDonutChart"), donutOptions);
            donutChart.render();
        @endif
    });
</script>
@endpush
