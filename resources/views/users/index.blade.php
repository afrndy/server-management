@extends('layouts.app')

@section('title', 'User Management')

@section('content')
<div class="container-fluid p-0">
    <div class="page-title-box">
        <div>
            <h4 class="mb-1 text-dark fw-bold">User Management</h4>
            <p class="text-muted mb-0">Manage system users, administrator accounts, access roles, and permissions.</p>
        </div>
        <div class="d-flex align-items-center gap-2">
            <a href="{{ route('users.create') }}" class="btn btn-primary">
                <i class="ri-user-add-line align-middle me-1"></i> Add New User
            </a>
        </div>
    </div>

    <!-- 3 Quick Metric Cards -->
    <div class="row mb-3">
        <div class="col-md-4">
            <div class="card card-animate">
                <div class="card-body">
                    <p class="text-uppercase fw-semibold text-muted text-truncate fs-12 mb-1">Total Users</p>
                    <h4 class="fs-22 fw-bold ff-secondary mb-0 text-dark">{{ $totalUsers }}</h4>
                    <small class="text-muted fs-11">Registered accounts</small>
                </div>
            </div>
        </div>
        <div class="col-md-4">
            <div class="card card-animate">
                <div class="card-body">
                    <p class="text-uppercase fw-semibold text-muted text-truncate fs-12 mb-1">Active Accounts</p>
                    <h4 class="fs-22 fw-bold ff-secondary mb-0 text-success">{{ $activeUsers }}</h4>
                    <small class="text-muted fs-11">Enabled logins</small>
                </div>
            </div>
        </div>
        <div class="col-md-4">
            <div class="card card-animate">
                <div class="card-body">
                    <p class="text-uppercase fw-semibold text-muted text-truncate fs-12 mb-1">Administrators</p>
                    <h4 class="fs-22 fw-bold ff-secondary mb-0 text-primary">{{ $adminCount }}</h4>
                    <small class="text-muted fs-11">Superuser privileges</small>
                </div>
            </div>
        </div>
    </div>

    <!-- Filter & Search Card -->
    <div class="card mb-4 shadow-sm border">
        <div class="card-body">
            <form action="{{ route('users.index') }}" method="GET" class="row g-3 align-items-center">
                <div class="col-md-5">
                    <div class="input-group">
                        <span class="input-group-text bg-light border-end-0"><i class="ri-search-line text-muted"></i></span>
                        <input type="text" name="search" class="form-control border-start-0" placeholder="Search by name, email, or username..." value="{{ request('search') }}">
                    </div>
                </div>
                <div class="col-md-3">
                    <select name="role" class="form-select" onchange="this.form.submit()">
                        <option value="">All Roles</option>
                        <option value="admin" {{ request('role') === 'admin' ? 'selected' : '' }}>Administrator</option>
                        <option value="operator" {{ request('role') === 'operator' ? 'selected' : '' }}>DevOps Operator</option>
                        <option value="viewer" {{ request('role') === 'viewer' ? 'selected' : '' }}>Viewer</option>
                    </select>
                </div>
                <div class="col-md-2">
                    <select name="status" class="form-select" onchange="this.form.submit()">
                        <option value="">All Statuses</option>
                        <option value="active" {{ request('status') === 'active' ? 'selected' : '' }}>Active</option>
                        <option value="inactive" {{ request('status') === 'inactive' ? 'selected' : '' }}>Inactive</option>
                    </select>
                </div>
                <div class="col-md-2 text-md-end">
                    <button type="submit" class="btn btn-primary me-2">Filter</button>
                    @if(request()->hasAny(['search', 'role', 'status']))
                        <a href="{{ route('users.index') }}" class="btn btn-light border">Reset</a>
                    @endif
                </div>
            </form>
        </div>
    </div>

    <!-- Users Table Card -->
    <div class="card shadow-sm border">
        <div class="card-header bg-white d-flex justify-content-between align-items-center">
            <h5 class="card-title text-dark">
                <i class="ri-team-line text-primary"></i> System Users List
            </h5>
            <span class="badge bg-light text-muted border">Showing {{ $users->count() }} of {{ $users->total() }} users</span>
        </div>
        <div class="card-body p-0">
            <div class="table-responsive">
                <table class="table table-custom table-hover align-middle mb-0">
                    <thead>
                        <tr>
                            <th>User Name</th>
                            <th>Email / Username</th>
                            <th>Role</th>
                            <th>Status</th>
                            <th>Registered On</th>
                            <th class="text-center" style="width: 140px;">Actions</th>
                        </tr>
                    </thead>
                    <tbody>
                        @forelse($users as $user)
                            <tr>
                                <td>
                                    <div class="d-flex align-items-center gap-3">
                                        <div class="avatar-xs rounded-circle bg-primary text-white fw-bold d-flex align-items-center justify-content-center fs-12">
                                            {{ strtoupper(substr($user->name, 0, 2)) }}
                                        </div>
                                        <div>
                                            <div class="fw-semibold text-dark">{{ $user->name }}</div>
                                            @if($user->id === Auth::id())
                                                <span class="badge badge-soft-primary fs-10 px-1 py-0">You</span>
                                            @endif
                                        </div>
                                    </div>
                                </td>
                                <td>
                                    <code class="text-dark fs-12">{{ $user->email }}</code>
                                </td>
                                <td>
                                    @if($user->role === 'admin')
                                        <span class="badge badge-soft-primary px-2 py-1"><i class="ri-shield-keyhole-line"></i> Administrator</span>
                                    @elseif($user->role === 'operator')
                                        <span class="badge badge-soft-info px-2 py-1"><i class="ri-user-settings-line"></i> Operator</span>
                                    @else
                                        <span class="badge bg-light text-muted border px-2 py-1"><i class="ri-eye-line"></i> Viewer</span>
                                    @endif
                                </td>
                                <td>
                                    @if($user->status === 'active')
                                        <span class="badge badge-soft-success">
                                            <span class="pulse-dot pulse-online"></span> Active
                                        </span>
                                    @else
                                        <span class="badge badge-soft-danger">
                                            <span class="pulse-dot pulse-offline"></span> Inactive
                                        </span>
                                    @endif
                                </td>
                                <td>
                                    <span class="fs-12 text-muted">{{ $user->created_at ? $user->created_at->format('M d, Y') : 'N/A' }}</span>
                                </td>
                                <td class="text-center">
                                    <div class="btn-group btn-group-sm">
                                        <a href="{{ route('users.edit', $user) }}" class="btn btn-light border" title="Edit User">
                                            <i class="ri-edit-line text-primary"></i> Edit
                                        </a>

                                        @if($user->id !== Auth::id())
                                            <form action="{{ route('users.destroy', $user) }}" method="POST" class="d-inline" onsubmit="return confirm(@js('Are you sure you want to delete user \''.$user->name.'\'?'))">
                                                @csrf
                                                @method('DELETE')
                                                <button type="submit" class="btn btn-light border" title="Delete User">
                                                    <i class="ri-delete-bin-line text-danger"></i>
                                                </button>
                                            </form>
                                        @else
                                            <button type="button" class="btn btn-light border disabled" title="Cannot delete your own account">
                                                <i class="ri-lock-line text-muted"></i>
                                            </button>
                                        @endif
                                    </div>
                                </td>
                            </tr>
                        @empty
                            <tr>
                                <td colspan="6" class="text-center py-5 text-muted">
                                    <i class="ri-user-unfollow-line fs-36 mb-2 d-block"></i>
                                    <h6 class="fw-bold">No Users Found</h6>
                                    <p class="fs-12 mb-0">Try adjusting your search criteria or add a new user.</p>
                                </td>
                            </tr>
                        @endforelse
                    </tbody>
                </table>
            </div>
        </div>
    </div>

    <div class="d-flex justify-content-end mt-3">
        {{ $users->links() }}
    </div>
</div>
@endsection
