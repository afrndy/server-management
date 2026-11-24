@extends('layouts.app')

@section('title', 'Add SSH Server')

@section('content')
<div class="container-fluid p-0">
    <div class="page-title-box">
        <div>
            <h4 class="mb-1 text-dark fw-bold">Add New Server via SSH</h4>
            <p class="text-muted mb-0">Connect your Linux server for automated configuration scanning and performance auditing.</p>
        </div>
        <a href="{{ route('servers.index') }}" class="btn btn-light border">
            <i class="ri-arrow-left-line align-middle me-1"></i> Back
        </a>
    </div>

    <div class="row justify-content-center">
        <div class="col-lg-8">
            <div class="card shadow-sm border">
                <div class="card-header bg-white">
                    <h5 class="card-title text-dark">
                        <i class="ri-terminal-box-line text-primary"></i> Server SSH Credentials
                    </h5>
                </div>
                <div class="card-body p-4">
                    <form action="{{ route('servers.store') }}" method="POST">
                        @csrf

                        <!-- Server Display Name -->
                        <div class="mb-3">
                            <label class="form-label fw-semibold">Server Label Name <span class="text-danger">*</span></label>
                            <input type="text" name="name" class="form-control @error('name') is-invalid @enderror" placeholder="e.g. Production Web SG-01" value="{{ old('name') }}" required>
                            @error('name')
                                <div class="invalid-feedback">{{ $message }}</div>
                            @enderror
                            <div class="form-text">A friendly name for identifying the server on your dashboard.</div>
                        </div>

                        <!-- IP & Port -->
                        <div class="row">
                            <div class="col-md-8 mb-3">
                                <label class="form-label fw-semibold">IP Address / Hostname <span class="text-danger">*</span></label>
                                <input type="text" name="ip_address" class="form-control @error('ip_address') is-invalid @enderror" placeholder="178.128.94.42 or web.domain.com" value="{{ old('ip_address') }}" required>
                                @error('ip_address')
                                    <div class="invalid-feedback">{{ $message }}</div>
                                @enderror
                            </div>
                            <div class="col-md-4 mb-3">
                                <label class="form-label fw-semibold">SSH Port <span class="text-danger">*</span></label>
                                <input type="number" name="ssh_port" class="form-control @error('ssh_port') is-invalid @enderror" value="{{ old('ssh_port', 22) }}" required>
                                @error('ssh_port')
                                    <div class="invalid-feedback">{{ $message }}</div>
                                @enderror
                            </div>
                        </div>

                        <!-- SSH Username -->
                        <div class="mb-3">
                            <label class="form-label fw-semibold">SSH Username <span class="text-danger">*</span></label>
                            <input type="text" name="ssh_username" class="form-control @error('ssh_username') is-invalid @enderror" value="{{ old('ssh_username', 'root') }}" required>
                            @error('ssh_username')
                                <div class="invalid-feedback">{{ $message }}</div>
                            @enderror
                            <div class="form-text">Use <code>root</code>, or an administrator account and configure root access below.</div>
                        </div>

                        <!-- Auth Method Toggle -->
                        <div class="mb-3">
                            <label class="form-label fw-semibold">Authentication Method <span class="text-danger">*</span></label>
                            <div class="d-flex gap-4 mt-1">
                                <div class="form-check">
                                    <input class="form-check-input" type="radio" name="auth_type" id="auth_password" value="password" {{ old('auth_type', 'password') === 'password' ? 'checked' : '' }} onchange="toggleAuthFields()">
                                    <label class="form-check-label fw-medium" for="auth_password">
                                        <i class="ri-lock-password-line text-primary me-1"></i> SSH Password
                                    </label>
                                </div>
                                <div class="form-check">
                                    <input class="form-check-input" type="radio" name="auth_type" id="auth_key" value="key" {{ old('auth_type') === 'key' ? 'checked' : '' }} onchange="toggleAuthFields()">
                                    <label class="form-check-label fw-medium" for="auth_key">
                                        <i class="ri-key-2-line text-success me-1"></i> SSH Private Key (Recommended)
                                    </label>
                                </div>
                            </div>
                        </div>

                        <!-- Password Field -->
                        <div id="password_section" class="mb-3">
                            <label class="form-label fw-semibold">SSH Password</label>
                            <input type="password" name="ssh_password" class="form-control @error('ssh_password') is-invalid @enderror" placeholder="Enter root/user password...">
                            @error('ssh_password')
                                <div class="invalid-feedback">{{ $message }}</div>
                            @enderror
                        </div>

                        <!-- Key Field -->
                        <div id="key_section" class="mb-3" style="display: none;">
                            <label class="form-label fw-semibold">SSH Private Key (OpenSSH / PEM)</label>
                            <textarea name="ssh_private_key" rows="6" class="form-control font-monospace fs-12 @error('ssh_private_key') is-invalid @enderror" placeholder="-----BEGIN OPENSSH PRIVATE KEY----- ... -----END OPENSSH PRIVATE KEY-----">{{ old('ssh_private_key') }}</textarea>
                            @error('ssh_private_key')
                                <div class="invalid-feedback">{{ $message }}</div>
                            @enderror

                            <div class="mt-2">
                                <label class="form-label fw-semibold fs-13">Private Key Passphrase (Optional, if key is encrypted)</label>
                                <input type="password" name="ssh_key_passphrase" class="form-control" placeholder="Leave empty if no passphrase" value="{{ old('ssh_key_passphrase') }}">
                            </div>
                        </div>

                        @include('servers.partials.privilege-fields')

                        <!-- Auto-Scan Checkbox -->
                        <div class="form-check mb-4 p-3 bg-light rounded border">
                            <input class="form-check-input" type="checkbox" name="auto_scan" id="auto_scan" value="1" checked>
                            <label class="form-check-label fw-semibold text-dark" for="auto_scan">
                                <i class="ri-radar-line text-primary me-1"></i> Run configuration scan and performance audit immediately after saving
                            </label>
                            <div class="text-muted fs-11 ps-4 mt-1">
                                The engine will automatically inspect Nginx, Apache, PHP, SSH, check firewalls, and analyze server logs.
                            </div>
                        </div>

                        <!-- Live SSH Test Status Alert -->
                        <div id="testResultAlert" class="mb-4" style="display: none;"></div>

                        <div class="d-flex justify-content-between align-items-center pt-3 border-top">
                            <a href="{{ route('servers.index') }}" class="btn btn-light border">Cancel</a>
                            <div class="d-flex align-items-center gap-2">
                                <button type="button" class="btn btn-outline-primary px-3" id="btnTestSsh" onclick="testSshCredentials()">
                                    <i class="ri-wifi-line align-middle me-1"></i> Test SSH Connection
                                </button>
                                <button type="submit" class="btn btn-primary px-4" id="btnSaveServer" disabled title="Please test SSH connection first to enable saving">
                                    <i class="ri-check-line align-middle me-1"></i> Save &amp; Connect Server
                                </button>
                            </div>
                        </div>
                    </form>
                </div>
            </div>
        </div>
    </div>
</div>
@endsection

@push('scripts')
@include('servers.partials.privilege-script')
<script>
    let isSshVerified = false;

    function toggleAuthFields() {
        const isPassword = document.getElementById('auth_password').checked;
        document.getElementById('password_section').style.display = isPassword ? 'block' : 'none';
        document.getElementById('key_section').style.display = isPassword ? 'none' : 'block';
        togglePrivilegeFields();
        invalidateSshTest();
    }

    function invalidateSshTest() {
        if (isSshVerified) {
            isSshVerified = false;
            const btnSave = document.getElementById('btnSaveServer');
            const btnTest = document.getElementById('btnTestSsh');
            const alertBox = document.getElementById('testResultAlert');

            btnSave.disabled = true;
            btnSave.setAttribute('title', 'Please test SSH connection first to enable saving');
            btnTest.className = 'btn btn-outline-primary px-3';
            btnTest.innerHTML = '<i class="ri-wifi-line align-middle me-1"></i> Test SSH Connection';

            alertBox.style.display = 'block';
            alertBox.innerHTML = `
                <div class="alert alert-warning py-2 fs-12 mb-0 d-flex align-items-center">
                    <i class="ri-information-line fs-16 me-2 text-warning"></i>
                    <span>SSH parameters modified. Please click <strong>Test SSH Connection</strong> again to verify credentials before saving.</span>
                </div>
            `;
        }
    }

    function testSshCredentials() {
        const ip = document.querySelector('input[name="ip_address"]').value.trim();
        const port = document.querySelector('input[name="ssh_port"]').value.trim() || 22;
        const user = document.querySelector('input[name="ssh_username"]').value.trim();
        const authType = document.querySelector('input[name="auth_type"]:checked').value;
        const password = document.querySelector('input[name="ssh_password"]').value;
        const privateKey = document.querySelector('textarea[name="ssh_private_key"]').value;
        const passphrase = document.querySelector('input[name="ssh_key_passphrase"]').value;

        const btnTest = document.getElementById('btnTestSsh');
        const btnSave = document.getElementById('btnSaveServer');
        const alertBox = document.getElementById('testResultAlert');

        // Frontend validation
        if (!ip) {
            alertBox.style.display = 'block';
            alertBox.innerHTML = '<div class="alert alert-danger py-2 fs-12 mb-0"><i class="ri-error-warning-line me-1"></i> Please enter an IP Address or Hostname.</div>';
            document.querySelector('input[name="ip_address"]').focus();
            return;
        }

        if (!user) {
            alertBox.style.display = 'block';
            alertBox.innerHTML = '<div class="alert alert-danger py-2 fs-12 mb-0"><i class="ri-error-warning-line me-1"></i> Please enter an SSH Username.</div>';
            document.querySelector('input[name="ssh_username"]').focus();
            return;
        }

        if (authType === 'password' && !password) {
            alertBox.style.display = 'block';
            alertBox.innerHTML = '<div class="alert alert-danger py-2 fs-12 mb-0"><i class="ri-error-warning-line me-1"></i> Please enter your SSH Password.</div>';
            document.querySelector('input[name="ssh_password"]').focus();
            return;
        }

        if (authType === 'key' && !privateKey.trim()) {
            alertBox.style.display = 'block';
            alertBox.innerHTML = '<div class="alert alert-danger py-2 fs-12 mb-0"><i class="ri-error-warning-line me-1"></i> Please paste your SSH Private Key.</div>';
            document.querySelector('textarea[name="ssh_private_key"]').focus();
            return;
        }

        // Show testing state
        btnTest.disabled = true;
        btnTest.innerHTML = '<span class="spinner-border spinner-border-sm me-1"></span> Testing Connection...';
        btnSave.disabled = true;

        alertBox.style.display = 'block';
        alertBox.innerHTML = `
            <div class="alert alert-info py-2 fs-12 mb-0 d-flex align-items-center">
                <span class="spinner-border spinner-border-sm me-2 text-info"></span>
                <span>Connecting to <strong>${escapeHtml(user)}@${escapeHtml(ip)}:${escapeHtml(port)}</strong> via SSH and validating credentials...</span>
            </div>
        `;

        fetch('{{ route("servers.test-raw-connection") }}', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'X-CSRF-TOKEN': document.querySelector('meta[name="csrf-token"]').content,
                'Accept': 'application/json'
            },
            body: JSON.stringify({
                ip_address: ip,
                ssh_port: port,
                ssh_username: user,
                auth_type: authType,
                ssh_password: password,
                ssh_private_key: privateKey,
                ssh_key_passphrase: passphrase,
                ...privilegePayload()
            })
        })
        .then(response => {
            if (!response.ok) {
                return response.json().then(err => { throw err; });
            }
            return response.json();
        })
        .then(data => {
            btnTest.disabled = false;

            if (data.success) {
                isSshVerified = true;
                btnTest.className = 'btn btn-success px-3';
                btnTest.innerHTML = '<i class="ri-checkbox-circle-line align-middle me-1"></i> Connection Verified ✓';

                // Unlock Save button
                btnSave.disabled = false;
                btnSave.removeAttribute('title');
                btnSave.classList.add('shadow');

                alertBox.innerHTML = `
                    <div class="alert alert-success d-flex align-items-center justify-content-between mb-0 shadow-sm border-0 py-3">
                        <div class="d-flex align-items-center">
                            <i class="ri-checkbox-circle-fill fs-22 text-success me-3"></i>
                            <div>
                                <h6 class="mb-0 fw-bold text-success">SSH Connection Verified Successfully!</h6>
                                <span class="fs-12 text-muted">Detected OS: <strong class="text-dark">${escapeHtml(data.os)}</strong> &bull; Uptime: <strong>${escapeHtml(data.uptime)}</strong></span>
                                ${renderPrivilegeResult(data.privilege)}
                                ${renderHostKey(data.host_key)}
                            </div>
                        </div>
                        <span class="badge bg-success fs-12 px-3 py-2">
                            <i class="ri-lock-unlock-line me-1"></i> Save Unlocked
                        </span>
                    </div>
                `;
            } else {
                isSshVerified = false;
                btnTest.className = 'btn btn-outline-danger px-3';
                btnTest.innerHTML = '<i class="ri-refresh-line align-middle me-1"></i> Retry Test SSH';
                btnSave.disabled = true;
                btnSave.setAttribute('title', 'SSH test failed. Please verify credentials first.');

                alertBox.innerHTML = `
                    <div class="alert alert-danger d-flex align-items-start mb-0 shadow-sm border-0 py-3">
                        <i class="ri-error-warning-fill fs-22 text-danger me-3 mt-1"></i>
                        <div>
                            <h6 class="mb-1 fw-bold text-danger">SSH Connection Failed</h6>
                            <div class="fs-12 text-dark mb-1">${escapeHtml(data.message || 'Authentication error or host unreachable.')}</div>
                            <small class="text-muted fs-11">Please check host IP, SSH port, username, password/key and ensure SSH daemon is accepting connections.</small>
                        </div>
                    </div>
                `;
            }
        })
        .catch(err => {
            btnTest.disabled = false;
            btnTest.className = 'btn btn-outline-danger px-3';
            btnTest.innerHTML = '<i class="ri-refresh-line align-middle me-1"></i> Retry Test SSH';
            btnSave.disabled = true;

            const msg = err.message || (err.errors ? Object.values(err.errors).flat().join(', ') : 'Connection error occurred.');
            alertBox.innerHTML = `
                <div class="alert alert-danger d-flex align-items-start mb-0 py-3">
                    <i class="ri-close-circle-fill fs-22 text-danger me-3 mt-1"></i>
                    <div>
                        <h6 class="mb-1 fw-bold text-danger">Test Request Failed</h6>
                        <span class="fs-12">${escapeHtml(msg)}</span>
                    </div>
                </div>
            `;
        });
    }

    document.addEventListener("DOMContentLoaded", function() {
        toggleAuthFields();

        // Listen for changes to credential fields to re-lock save button if modified
        const inputs = [
            'input[name="ip_address"]',
            'input[name="ssh_port"]',
            'input[name="ssh_username"]',
            'input[name="ssh_password"]',
            'textarea[name="ssh_private_key"]',
            'input[name="ssh_key_passphrase"]'
        ];

        inputs.forEach(selector => {
            const el = document.querySelector(selector);
            if (el) {
                el.addEventListener('input', invalidateSshTest);
            }
        });

        privilegeFieldSelectors.forEach(selector => {
            document.querySelectorAll(selector).forEach(el => {
                el.addEventListener('input', invalidateSshTest);
                el.addEventListener('change', invalidateSshTest);
            });
        });
    });
</script>
@endpush
