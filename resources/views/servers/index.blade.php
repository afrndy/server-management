@extends('layouts.app')

@section('title', 'Server Fleet')

@section('content')
<div class="container-fluid p-0">
    <div class="page-title-box">
        <div>
            <h4 class="mb-1 text-dark fw-bold">SSH Server Fleet Management</h4>
            <p class="text-muted mb-0">Manage SSH server credentials, execute deep configuration scans, and audit performance.</p>
        </div>
        @can('manage-servers')
        <div class="d-flex align-items-center gap-2">
            <a href="{{ route('servers.create') }}" class="btn btn-primary">
                <i class="ri-add-line align-middle me-1"></i> Add SSH Server
            </a>
        </div>
        @endcan
    </div>

    <!-- Search & Filter Card -->
    <div class="card mb-4">
        <div class="card-body">
            <form action="{{ route('servers.index') }}" method="GET" class="row g-3 align-items-center">
                <div class="col-md-5">
                    <div class="input-group">
                        <span class="input-group-text bg-light border-end-0"><i class="ri-search-line text-muted"></i></span>
                        <input type="text" name="search" class="form-control border-start-0" placeholder="Search server name, IP address, OS..." value="{{ request('search') }}">
                    </div>
                </div>
                <div class="col-md-3">
                    <select name="status" class="form-select" onchange="this.form.submit()">
                        <option value="">All Statuses</option>
                        <option value="online" {{ request('status') === 'online' ? 'selected' : '' }}>Online</option>
                        <option value="error" {{ request('status') === 'error' ? 'selected' : '' }}>Error / Offline</option>
                        <option value="pending" {{ request('status') === 'pending' ? 'selected' : '' }}>Pending Scan</option>
                    </select>
                </div>
                <div class="col-md-4 text-md-end">
                    <button type="submit" class="btn btn-primary me-2">Filter</button>
                    @if(request()->hasAny(['search', 'status']))
                        <a href="{{ route('servers.index') }}" class="btn btn-light border">Reset</a>
                    @endif
                </div>
            </form>
        </div>
    </div>

    <!-- Servers Grid / Table -->
    <div class="row">
        @forelse($servers as $server)
            <div class="col-xl-4 col-md-6 mb-4">
                <div class="card h-100 shadow-sm border">
                    <div class="card-header bg-white d-flex justify-content-between align-items-center">
                        <div class="d-flex align-items-center gap-2">
                            <span class="avatar-xs rounded-2 bg-light text-primary d-flex align-items-center justify-content-center border">
                                <i class="ri-server-line fs-14"></i>
                            </span>
                            <div>
                                <h6 class="mb-0 fw-bold text-dark">{{ $server->name }}</h6>
                                <span class="text-muted fs-11 font-monospace">{{ $server->ip_address }}:{{ $server->ssh_port }}</span>
                            </div>
                        </div>
                        <div>
                            @if($server->status === 'online')
                                <span class="badge badge-soft-success"><span class="pulse-dot pulse-online"></span> Online</span>
                            @elseif($server->status === 'error')
                                <span class="badge badge-soft-danger"><span class="pulse-dot pulse-offline"></span> Error</span>
                            @else
                                <span class="badge bg-light text-muted border">Pending</span>
                            @endif
                            @if($server->isScanInProgress())
                                <a href="{{ route('scan-activity.index') }}" class="badge badge-soft-info text-decoration-none">
                                    <span class="spinner-border spinner-border-sm me-1" style="width: .6rem; height: .6rem;"></span>{{ $server->scan_state === 'queued' ? 'Queued' : 'Scanning' }}
                                </a>
                            @endif
                        </div>
                    </div>
                    <div class="card-body">
                        <!-- OS & Specs -->
                        <div class="mb-3">
                            <span class="badge bg-light text-dark border">
                                <i class="ri-ubuntu-line text-danger me-1"></i> {{ $server->os_info ?: 'Linux (Pending Scan)' }}
                            </span>
                            @if($server->web_server_type === 'nginx')
                                <span class="badge badge-soft-success"><i class="ri-global-line"></i> Nginx</span>
                            @elseif($server->web_server_type === 'apache')
                                <span class="badge badge-soft-danger"><i class="ri-server-line"></i> Apache</span>
                            @endif
                        </div>

                        <!-- Scores -->
                        <div class="row g-2 mb-3 text-center">
                            <div class="col-6">
                                <div class="p-2 border rounded bg-light">
                                    <div class="fs-11 text-muted text-uppercase">Performance</div>
                                    <div class="fs-16 fw-bold {{ $server->performance_score >= 80 ? 'text-success' : ($server->performance_score >= 60 ? 'text-warning' : 'text-danger') }}">
                                        {{ $server->performance_score }}/100
                                    </div>
                                </div>
                            </div>
                            <div class="col-6">
                                <div class="p-2 border rounded bg-light">
                                    <div class="fs-11 text-muted text-uppercase">Security</div>
                                    <div class="fs-16 fw-bold {{ $server->security_score >= 80 ? 'text-success' : ($server->security_score >= 60 ? 'text-warning' : 'text-danger') }}">
                                        {{ $server->security_score }}/100
                                    </div>
                                </div>
                            </div>
                        </div>

                        <!-- RAM & Disk usage bars -->
                        <div class="mb-2">
                            <div class="d-flex justify-content-between fs-11 mb-1">
                                <span class="text-muted">RAM Usage:</span>
                                <strong>{{ $server->ram_used_mb }} / {{ $server->ram_total_mb }} MB ({{ $server->ram_usage_percentage }}%)</strong>
                            </div>
                            <div class="progress" style="height: 6px;">
                                <div class="progress-bar {{ $server->ram_usage_percentage > 85 ? 'bg-danger' : 'bg-primary' }}" style="width: {{ $server->ram_usage_percentage }}%;"></div>
                            </div>
                        </div>

                        <div class="mb-3">
                            <div class="d-flex justify-content-between fs-11 mb-1">
                                <span class="text-muted">Root Disk:</span>
                                <strong>{{ $server->disk_used_gb }} / {{ $server->disk_total_gb }} GB ({{ $server->disk_usage_percentage }}%)</strong>
                            </div>
                            <div class="progress" style="height: 6px;">
                                <div class="progress-bar bg-info" style="width: {{ $server->disk_usage_percentage }}%;"></div>
                            </div>
                        </div>

                        <!-- Scan metadata -->
                        <div class="d-flex justify-content-between align-items-center fs-11 text-muted border-top pt-2">
                            <span>Last Scan:</span>
                            <span>{{ $server->last_scanned_at ? $server->last_scanned_at->diffForHumans() : 'Never' }}</span>
                        </div>
                    </div>
                    <div class="card-footer bg-white border-top d-flex justify-content-between align-items-center">
                        <div class="d-flex align-items-center gap-1">
                            @can('manage-servers')
                            <form action="{{ route('servers.scan', $server) }}" method="POST" class="d-inline" data-server-name="{{ $server->name }}">
                                @csrf
                                <button type="submit" class="btn btn-sm btn-light border" title="Scan Server Now" @disabled($server->isScanInProgress())>
                                    <i class="ri-refresh-line text-success align-middle"></i> Scan
                                </button>
                            </form>
                            <form action="{{ route('servers.test-connection', $server) }}" method="POST" class="d-inline">
                                @csrf
                                <button type="submit" class="btn btn-sm btn-light border" title="Test SSH Connection">
                                    <i class="ri-wifi-line text-primary align-middle"></i> Test SSH
                                </button>
                            </form>
                            @endcan
                        </div>
                        <a href="{{ route('servers.show', $server) }}" class="btn btn-sm btn-primary">
                            View Details <i class="ri-arrow-right-line align-middle ms-1"></i>
                        </a>
                    </div>
                </div>
            </div>
        @empty
            <div class="col-12">
                <div class="card text-center py-5">
                    <div class="card-body">
                        <i class="ri-server-line fs-48 text-muted mb-3 d-block"></i>
                        <h5 class="fw-bold">No Servers Registered Yet</h5>
                        <p class="text-muted">Connect your first Linux server credentials to start analyzing Nginx, Apache, and log performance.</p>
                        @can('manage-servers')
                        <a href="{{ route('servers.create') }}" class="btn btn-primary">
                            <i class="ri-add-line align-middle me-1"></i> Add Server Now
                        </a>
                        @endcan
                    </div>
                </div>
            </div>
        @endforelse
    </div>

    <div class="d-flex justify-content-end">
        {{ $servers->links() }}
    </div>
</div>
@endsection
