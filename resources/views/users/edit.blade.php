@extends('layouts.app')

@section('title', 'Edit User - ' . $user->name)

@section('content')
<div class="container-fluid p-0">
    <div class="page-title-box">
        <div>
            <h4 class="mb-1 text-dark fw-bold">Edit User Account</h4>
            <p class="text-muted mb-0">Update account credentials, permissions role, and active status.</p>
        </div>
        <a href="{{ route('users.index') }}" class="btn btn-light border">
            <i class="ri-arrow-left-line align-middle me-1"></i> Back to Users List
        </a>
    </div>

    <div class="row justify-content-center">
        <div class="col-lg-7">
            <div class="card shadow-sm border">
                <div class="card-header bg-white d-flex align-items-center justify-content-between">
                    <h5 class="card-title text-dark mb-0">
                        <i class="ri-edit-line text-primary me-1"></i> Edit User: {{ $user->name }}
                    </h5>
                    <span class="badge {{ $user->status === 'active' ? 'bg-success' : 'bg-secondary' }}">
                        {{ ucfirst($user->status ?? 'active') }}
                    </span>
                </div>
                <div class="card-body p-4">
                    <form action="{{ route('users.update', $user) }}" method="POST">
                        @csrf
                        @method('PUT')

                        <!-- Full Name -->
                        <div class="mb-3">
                            <label class="form-label fw-semibold">Full Name <span class="text-danger">*</span></label>
                            <input type="text" name="name" class="form-control @error('name') is-invalid @enderror" value="{{ old('name', $user->name) }}" required autofocus>
                            @error('name')
                                <div class="invalid-feedback">{{ $message }}</div>
                            @enderror
                        </div>

                        <!-- Username / Email -->
                        <div class="mb-3">
                            <label class="form-label fw-semibold">Username / Email Address <span class="text-danger">*</span></label>
                            <input type="text" name="email" class="form-control @error('email') is-invalid @enderror" value="{{ old('email', $user->email) }}" required>
                            @error('email')
                                <div class="invalid-feedback">{{ $message }}</div>
                            @enderror
                            <div class="form-text">Used to sign in to the platform.</div>
                        </div>

                        <!-- Role & Status -->
                        <div class="row">
                            <div class="col-md-6 mb-3">
                                <label class="form-label fw-semibold">Access Role <span class="text-danger">*</span></label>
                                <select name="role" class="form-select @error('role') is-invalid @enderror" required>
                                    <option value="admin" {{ old('role', $user->role) === 'admin' ? 'selected' : '' }}>Administrator (Full Access)</option>
                                    <option value="operator" {{ old('role', $user->role) === 'operator' ? 'selected' : '' }}>DevOps Operator (Scan &amp; Execute)</option>
                                    <option value="viewer" {{ old('role', $user->role) === 'viewer' ? 'selected' : '' }}>Viewer (Read-Only)</option>
                                </select>
                                @error('role')
                                    <div class="invalid-feedback">{{ $message }}</div>
                                @enderror
                            </div>

                            <div class="col-md-6 mb-3">
                                <label class="form-label fw-semibold">Account Status <span class="text-danger">*</span></label>
                                <select name="status" class="form-select @error('status') is-invalid @enderror" required>
                                    <option value="active" {{ old('status', $user->status ?? 'active') === 'active' ? 'selected' : '' }}>Active (Can Login)</option>
                                    <option value="inactive" {{ old('status', $user->status) === 'inactive' ? 'selected' : '' }}>Inactive (Disabled)</option>
                                </select>
                                @error('status')
                                    <div class="invalid-feedback">{{ $message }}</div>
                                @enderror
                            </div>
                        </div>

                        <!-- Password Change Section (Optional) -->
                        <div class="border rounded p-3 bg-light mb-4">
                            <h6 class="fw-semibold text-dark mb-1">
                                <i class="ri-lock-password-line text-warning me-1"></i> Change Password (Optional)
                            </h6>
                            <p class="text-muted fs-12 mb-3">Leave blank if you do not want to alter the existing password.</p>

                            <div class="row">
                                <div class="col-md-6 mb-2">
                                    <label class="form-label fw-semibold fs-13">New Password</label>
                                    <input type="password" name="password" class="form-control @error('password') is-invalid @enderror" placeholder="At least 10 characters, letters and numbers">
                                    @error('password')
                                        <div class="invalid-feedback">{{ $message }}</div>
                                    @enderror
                                </div>

                                <div class="col-md-6 mb-2">
                                    <label class="form-label fw-semibold fs-13">Confirm New Password</label>
                                    <input type="password" name="password_confirmation" class="form-control" placeholder="Re-type new password">
                                </div>
                            </div>
                        </div>

                        <div class="d-flex justify-content-between align-items-center border-top pt-3">
                            <a href="{{ route('users.index') }}" class="btn btn-light border">Cancel</a>
                            <button type="submit" class="btn btn-primary px-4">
                                <i class="ri-save-line align-middle me-1"></i> Save Changes
                            </button>
                        </div>
                    </form>
                </div>
                <div class="card-footer bg-light text-muted fs-12 py-2 px-4 d-flex justify-content-between">
                    <span>Account ID: #{{ $user->id }}</span>
                    <span>Created: {{ $user->created_at ? $user->created_at->format('d M Y, H:i') : 'N/A' }}</span>
                </div>
            </div>

            <div class="card shadow-sm border mt-3">
                <div class="card-body d-flex flex-wrap align-items-center justify-content-between gap-2 py-3 px-4">
                    <div class="fs-13">
                        <i class="ri-shield-keyhole-line text-primary me-1"></i> Two-factor authentication:
                        @if($user->hasTwoFactorEnabled())
                            <strong class="text-success">enabled</strong>
                        @else
                            <strong class="text-muted">disabled</strong>
                        @endif
                    </div>
                    @if($user->hasTwoFactorEnabled() && ! $user->is(Auth::user()))
                        <form action="{{ route('users.two-factor.reset', $user) }}" method="POST"
                              onsubmit="return confirm('Remove two-factor authentication from {{ addslashes($user->name) }}? Only do this after verifying their identity (lost phone and no recovery codes).')">
                            @csrf
                            @method('DELETE')
                            <button type="submit" class="btn btn-sm btn-outline-danger">Reset 2FA</button>
                        </form>
                    @endif
                </div>
            </div>
        </div>
    </div>
</div>
@endsection
