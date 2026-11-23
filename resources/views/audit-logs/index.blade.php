@extends('layouts.app')

@section('title', 'Audit Log')

@php
    $actionStyles = [
        'security.' => 'badge-soft-danger',
        'auth.login_failed' => 'badge-soft-danger',
        'auth.login_blocked' => 'badge-soft-danger',
        'terminal.' => 'badge-soft-warning',
        'server.deleted' => 'badge-soft-warning',
        'user.' => 'badge-soft-info',
        'auth.' => 'badge-soft-secondary',
    ];
    $badgeFor = function (string $action) use ($actionStyles): string {
        foreach ($actionStyles as $prefix => $class) {
            if (str_starts_with($action, $prefix)) {
                return $class;
            }
        }

        return 'badge-soft-primary';
    };
@endphp

@section('content')
<div class="container-fluid p-0">
    <div class="page-title-box">
        <div>
            <h4 class="mb-1 text-dark fw-bold">Audit Log</h4>
            <p class="text-muted mb-0">Who did what and when: sign-ins, server changes, scans, terminal commands and user management.</p>
        </div>
    </div>

    <!-- Filter Card -->
    <div class="card mb-4 shadow-sm border">
        <div class="card-body">
            <form action="{{ route('audit-logs.index') }}" method="GET" class="row g-3 align-items-end">
                <div class="col-lg-3 col-md-6">
                    <label class="form-label fs-12 text-muted mb-1">Search</label>
                    <div class="input-group">
                        <span class="input-group-text bg-light border-end-0"><i class="ri-search-line text-muted"></i></span>
                        <input type="text" name="search" class="form-control border-start-0" placeholder="Description, user, server, IP..." value="{{ request('search') }}">
                    </div>
                </div>
                <div class="col-lg-2 col-md-6">
                    <label class="form-label fs-12 text-muted mb-1">Action</label>
                    <select name="action" class="form-select">
                        <option value="">All actions</option>
                        <option value="security.*" {{ request('action') === 'security.*' ? 'selected' : '' }}>All security events</option>
                        @foreach($actions as $action)
                            <option value="{{ $action }}" {{ request('action') === $action ? 'selected' : '' }}>{{ $action }}</option>
                        @endforeach
                    </select>
                </div>
                <div class="col-lg-2 col-md-4">
                    <label class="form-label fs-12 text-muted mb-1">User</label>
                    <select name="user_id" class="form-select">
                        <option value="">All users</option>
                        @foreach($users as $user)
                            <option value="{{ $user->id }}" {{ (string) request('user_id') === (string) $user->id ? 'selected' : '' }}>{{ $user->name }}</option>
                        @endforeach
                    </select>
                </div>
                <div class="col-lg-2 col-md-4">
                    <label class="form-label fs-12 text-muted mb-1">Server</label>
                    <select name="server_id" class="form-select">
                        <option value="">All servers</option>
                        @foreach($servers as $server)
                            <option value="{{ $server->id }}" {{ (string) request('server_id') === (string) $server->id ? 'selected' : '' }}>{{ $server->name }}</option>
                        @endforeach
                    </select>
                </div>
                <div class="col-lg-1 col-md-2">
                    <label class="form-label fs-12 text-muted mb-1">From</label>
                    <input type="date" name="from" class="form-control" value="{{ request('from') }}">
                </div>
                <div class="col-lg-1 col-md-2">
                    <label class="form-label fs-12 text-muted mb-1">To</label>
                    <input type="date" name="to" class="form-control" value="{{ request('to') }}">
                </div>
                <div class="col-lg-1 col-md-12 d-flex gap-2">
                    <button type="submit" class="btn btn-primary">Filter</button>
                    @if(request()->hasAny(['search', 'action', 'user_id', 'server_id', 'from', 'to']))
                        <a href="{{ route('audit-logs.index') }}" class="btn btn-light border">Reset</a>
                    @endif
                </div>
            </form>
        </div>
    </div>

    <!-- Log Table -->
    <div class="card shadow-sm border">
        <div class="card-header bg-white d-flex justify-content-between align-items-center">
            <h5 class="card-title text-dark">
                <i class="ri-file-shield-2-line text-primary"></i> Activity
            </h5>
            <span class="badge bg-light text-muted border">{{ $logs->total() }} entries</span>
        </div>
        <div class="card-body p-0">
            <div class="table-responsive">
                <table class="table table-custom table-hover align-middle mb-0">
                    <thead>
                        <tr>
                            <th style="width: 160px;">Time</th>
                            <th>User</th>
                            <th>Action</th>
                            <th>Server</th>
                            <th>Details</th>
                            <th>IP</th>
                        </tr>
                    </thead>
                    <tbody>
                        @forelse($logs as $log)
                            <tr>
                                <td class="fs-12">
                                    <div class="text-dark">{{ $log->created_at->format('Y-m-d H:i:s') }}</div>
                                    <small class="text-muted">{{ $log->created_at->diffForHumans() }}</small>
                                </td>
                                <td class="fs-13">{{ $log->user_name ?? 'System' }}</td>
                                <td><span class="badge {{ $badgeFor($log->action) }} font-monospace">{{ $log->action }}</span></td>
                                <td class="fs-13">
                                    @if($log->server_id && $log->server)
                                        <a href="{{ route('servers.show', $log->server_id) }}">{{ $log->server_name }}</a>
                                    @else
                                        {{ $log->server_name ?? '—' }}
                                    @endif
                                </td>
                                <td class="fs-12" style="max-width: 480px;">
                                    @if(str_starts_with($log->action, 'terminal.'))
                                        <code class="text-break">{{ $log->description }}</code>
                                    @else
                                        <span class="text-break">{{ $log->description }}</span>
                                    @endif
                                    @if($log->metadata)
                                        <details class="mt-1">
                                            <summary class="text-muted fs-11">details</summary>
                                            <pre class="fs-11 mb-0 bg-light p-2 rounded text-wrap">{{ json_encode($log->metadata, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) }}</pre>
                                        </details>
                                    @endif
                                </td>
                                <td class="fs-12 font-monospace text-muted">{{ $log->ip_address ?? '—' }}</td>
                            </tr>
                        @empty
                            <tr>
                                <td colspan="6" class="text-center py-5 text-muted">
                                    <i class="ri-file-search-line fs-36 mb-2 d-block"></i>
                                    <h6 class="fw-bold">No Activity Found</h6>
                                    <p class="fs-12 mb-0">Try adjusting the filters.</p>
                                </td>
                            </tr>
                        @endforelse
                    </tbody>
                </table>
            </div>
        </div>
    </div>

    <div class="d-flex justify-content-end mt-3">
        {{ $logs->links() }}
    </div>
</div>
@endsection
