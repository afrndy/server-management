@extends('layouts.app')

@section('title', 'Speed Recommendations & Optimizations')

@section('content')
<div class="container-fluid p-0">
    <div class="page-title-box">
        <div>
            <h4 class="mb-1 text-dark fw-bold">Server Recommendations &amp; Optimization Center</h4>
            <p class="text-muted mb-0">Prioritized configuration tuning for Nginx, Apache, PHP, and automated remediations based on log analysis.</p>
        </div>
    </div>

    <!-- Filter Card -->
    <div class="card mb-4 shadow-sm border">
        <div class="card-body">
            <form action="{{ route('recommendations.index') }}" method="GET" class="row g-3 align-items-center">
                <div class="col-md-3">
                    <label class="form-label fs-11 text-muted text-uppercase fw-semibold mb-1">Category</label>
                    <select name="category" class="form-select form-select-sm" onchange="this.form.submit()">
                        <option value="">All Categories</option>
                        <option value="nginx" {{ request('category') === 'nginx' ? 'selected' : '' }}>Nginx</option>
                        <option value="apache" {{ request('category') === 'apache' ? 'selected' : '' }}>Apache</option>
                        <option value="php" {{ request('category') === 'php' ? 'selected' : '' }}>PHP / FPM</option>
                        <option value="tls" {{ request('category') === 'tls' ? 'selected' : '' }}>TLS / Certificates</option>
                        <option value="hardening" {{ request('category') === 'hardening' ? 'selected' : '' }}>OS Hardening (CIS)</option>
                        <option value="database" {{ request('category') === 'database' ? 'selected' : '' }}>Database</option>
                        <option value="security" {{ request('category') === 'security' ? 'selected' : '' }}>Security &amp; SSH</option>
                        <option value="resource" {{ request('category') === 'resource' ? 'selected' : '' }}>Resource / RAM</option>
                        <option value="log_issue" {{ request('category') === 'log_issue' ? 'selected' : '' }}>Log Error Alert</option>
                    </select>
                </div>

                <div class="col-md-3">
                    <label class="form-label fs-11 text-muted text-uppercase fw-semibold mb-1">Severity</label>
                    <select name="severity" class="form-select form-select-sm" onchange="this.form.submit()">
                        <option value="">All Severities</option>
                        <option value="critical" {{ request('severity') === 'critical' ? 'selected' : '' }}>Critical</option>
                        <option value="warning" {{ request('severity') === 'warning' ? 'selected' : '' }}>Warning</option>
                        <option value="info" {{ request('severity') === 'info' ? 'selected' : '' }}>Information / Suggestion</option>
                    </select>
                </div>

                <div class="col-md-3">
                    <label class="form-label fs-11 text-muted text-uppercase fw-semibold mb-1">Resolution Status</label>
                    <select name="status" class="form-select form-select-sm" onchange="this.form.submit()">
                        <option value="unresolved" {{ request('status', 'unresolved') === 'unresolved' ? 'selected' : '' }}>Unresolved</option>
                        <option value="resolved" {{ request('status') === 'resolved' ? 'selected' : '' }}>Resolved</option>
                        <option value="all" {{ request('status') === 'all' ? 'selected' : '' }}>All Statuses</option>
                    </select>
                </div>

                <div class="col-md-3 text-md-end pt-md-3">
                    <button type="submit" class="btn btn-sm btn-primary me-2">Apply Filters</button>
                    @if(request()->hasAny(['category', 'severity', 'status']))
                        <a href="{{ route('recommendations.index') }}" class="btn btn-sm btn-light border">Reset</a>
                    @endif
                </div>
            </form>
        </div>
    </div>

    <!-- Recommendations List -->
    <div class="row">
        @forelse($recommendations as $rec)
            <div class="col-12 mb-3">
                <div class="card shadow-sm border {{ $rec->is_resolved ? 'bg-light opacity-75' : '' }}">
                    <div class="card-header bg-white d-flex flex-wrap justify-content-between align-items-center gap-2">
                        <div class="d-flex align-items-center gap-2">
                            @if($rec->severity === 'critical')
                                <span class="badge badge-soft-danger px-2 py-1 fs-11 text-uppercase fw-bold"><i class="ri-alarm-warning-fill"></i> Critical</span>
                            @elseif($rec->severity === 'warning')
                                <span class="badge badge-soft-warning px-2 py-1 fs-11 text-uppercase fw-bold"><i class="ri-alert-fill"></i> Warning</span>
                            @else
                                <span class="badge badge-soft-info px-2 py-1 fs-11 text-uppercase fw-bold"><i class="ri-information-fill"></i> Info</span>
                            @endif

                            <span class="badge bg-light text-dark border fs-11 text-uppercase">{{ $rec->category }}</span>

                            <a href="{{ route('servers.show', $rec->server) }}" class="badge bg-primary-subtle text-primary border border-primary-subtle fs-11 text-decoration-none">
                                <i class="ri-server-line me-1"></i> {{ $rec->server->name }} ({{ $rec->server->ip_address }})
                            </a>

                            <h5 class="card-title text-dark fs-14 mb-0 {{ $rec->is_resolved ? 'text-decoration-line-through' : '' }}">
                                {{ $rec->title }}
                            </h5>
                        </div>

                        <div>
                            @can('manage-servers')
                            <form action="{{ route('recommendations.toggle', $rec) }}" method="POST" class="d-inline">
                                @csrf
                                <button type="submit" class="btn btn-sm {{ $rec->is_resolved ? 'btn-outline-secondary' : 'btn-outline-success' }}">
                                    <i class="ri-checkbox-circle-line align-middle"></i>
                                    {{ $rec->is_resolved ? 'Reopen' : 'Mark Resolved' }}
                                </button>
                            </form>
                            @endcan
                        </div>
                    </div>

                    <div class="card-body">
                        <p class="text-muted fs-13 mb-3">{{ $rec->description }}</p>

                        <div class="row g-2 mb-3">
                            <div class="col-md-6">
                                <div class="p-2 border rounded bg-light fs-12">
                                    <div class="text-muted fw-semibold mb-1">Current Value:</div>
                                    <code class="text-danger fw-bold">{{ $rec->current_value }}</code>
                                </div>
                            </div>
                            <div class="col-md-6">
                                <div class="p-2 border rounded bg-light fs-12">
                                    <div class="text-muted fw-semibold mb-1">Target Optimal Value:</div>
                                    <code class="text-success fw-bold">{{ $rec->recommended_value }}</code>
                                </div>
                            </div>
                        </div>

                        <div class="p-2 bg-success-subtle text-success rounded fs-12 mb-3 fw-medium" style="background-color: rgba(10, 179, 156, 0.08);">
                            <i class="ri-line-chart-line me-1"></i> <strong>Performance / Security Impact:</strong> {{ $rec->impact }}
                        </div>

                        @if($rec->fix_command)
                            <div>
                                <div class="d-flex justify-content-between align-items-center mb-1">
                                    <span class="fs-11 text-uppercase fw-semibold text-muted font-monospace"><i class="ri-terminal-line"></i> {{ $rec->category === 'log_issue' ? 'Suggested Command (check before running):' : 'Automated Bash Command:' }}</span>
                                    <button type="button" class="btn btn-sm btn-light border py-0 px-2 fs-11" data-copy="{{ $rec->fix_command }}" onclick="copyToClipboard(this.dataset.copy, this)">
                                        <i class="ri-file-copy-line"></i> Copy Command
                                    </button>
                                </div>
                                <div class="terminal-box py-2 px-3 fs-12 font-monospace" style="white-space: pre-wrap;">{{ $rec->fix_command }}</div>
                                @if($rec->category === 'log_issue')
                                    <p class="text-muted fs-12 mt-2 mb-0"><i class="ri-information-line"></i> This alert comes from the server's log. It stays after a rescan as long as the incident is still in the recent log lines, even when the cause is fixed. Once you have dealt with it, click <strong>Mark Resolved</strong>.</p>
                                @endif
                            </div>
                        @endif
                    </div>
                </div>
            </div>
        @empty
            <div class="col-12">
                <div class="card text-center py-5">
                    <div class="card-body">
                        <i class="ri-checkbox-circle-fill text-success fs-48 mb-2 d-block"></i>
                        <h5 class="fw-bold">All Recommendations Resolved / No Issues Found</h5>
                        <p class="text-muted">No bottlenecks or critical alerts detected based on selected filters.</p>
                        <a href="{{ route('dashboard') }}" class="btn btn-primary">
                            Back to Dashboard Analytics
                        </a>
                    </div>
                </div>
            </div>
        @endforelse
    </div>

    <div class="d-flex justify-content-end">
        {{ $recommendations->links() }}
    </div>
</div>
@endsection
