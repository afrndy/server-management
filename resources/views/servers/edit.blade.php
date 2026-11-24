@extends('layouts.app')

@section('title', 'Edit Server')

@section('content')
<div class="container-fluid p-0">
    <div class="page-title-box">
        <div>
            <h4 class="mb-1 text-dark fw-bold">Edit Server: {{ $server->name }}</h4>
            <p class="text-muted mb-0">Update host information and SSH server credentials.</p>
        </div>
        <a href="{{ route('servers.show', $server) }}" class="btn btn-light border">
            <i class="ri-arrow-left-line align-middle me-1"></i> Back to Details
        </a>
    </div>

    <div class="row justify-content-center">
        <div class="col-lg-8">
            <div class="card shadow-sm border">
                <div class="card-header bg-white">
                    <h5 class="card-title text-dark">
                        <i class="ri-edit-line text-primary"></i> Update SSH Configuration
                    </h5>
                </div>
                <div class="card-body p-4">
                    <form action="{{ route('servers.update', $server) }}" method="POST">
                        @csrf
                        @method('PUT')

                        @if($errors->any())
                            <div class="alert alert-danger py-2 fs-12">
                                <ul class="mb-0 ps-3">
                                    @foreach($errors->all() as $error)
                                        <li>{{ $error }}</li>
                                    @endforeach
                                </ul>
                            </div>
                        @endif

                        <div class="mb-3">
                            <label class="form-label fw-semibold">Server Label Name <span class="text-danger">*</span></label>
                            <input type="text" name="name" class="form-control" value="{{ old('name', $server->name) }}" required>
                        </div>

                        <div class="row">
                            <div class="col-md-8 mb-3">
                                <label class="form-label fw-semibold">IP Address / Hostname <span class="text-danger">*</span></label>
                                <input type="text" name="ip_address" class="form-control" value="{{ old('ip_address', $server->ip_address) }}" required>
                            </div>
                            <div class="col-md-4 mb-3">
                                <label class="form-label fw-semibold">SSH Port <span class="text-danger">*</span></label>
                                <input type="number" name="ssh_port" class="form-control" value="{{ old('ssh_port', $server->ssh_port) }}" required>
                            </div>
                        </div>

                        <div class="mb-3">
                            <label class="form-label fw-semibold">SSH Username <span class="text-danger">*</span></label>
                            <input type="text" name="ssh_username" class="form-control" value="{{ old('ssh_username', $server->ssh_username) }}" required>
                        </div>

                        <div class="mb-3">
                            <label class="form-label fw-semibold">Authentication Method <span class="text-danger">*</span></label>
                            <div class="d-flex gap-4 mt-1">
                                <div class="form-check">
                                    <input class="form-check-input" type="radio" name="auth_type" id="auth_password" value="password" {{ old('auth_type', $server->auth_type) === 'password' ? 'checked' : '' }} onchange="toggleAuthFields()">
                                    <label class="form-check-label fw-medium" for="auth_password">
                                        SSH Password
                                    </label>
                                </div>
                                <div class="form-check">
                                    <input class="form-check-input" type="radio" name="auth_type" id="auth_key" value="key" {{ old('auth_type', $server->auth_type) === 'key' ? 'checked' : '' }} onchange="toggleAuthFields()">
                                    <label class="form-check-label fw-medium" for="auth_key">
                                        SSH Private Key
                                    </label>
                                </div>
                            </div>
                        </div>

                        <div id="password_section" class="mb-3">
                            <label class="form-label fw-semibold">New SSH Password</label>
                            <input type="password" name="ssh_password" class="form-control" placeholder="Leave empty to keep existing password">
                            <div class="form-text">Leave blank to retain current stored password.</div>
                        </div>

                        <div id="key_section" class="mb-3" style="display: none;">
                            <label class="form-label fw-semibold">New SSH Private Key</label>
                            <textarea name="ssh_private_key" rows="6" class="form-control font-monospace fs-12" placeholder="Leave empty to keep existing private key"></textarea>
                            
                            <div class="mt-2">
                                <label class="form-label fw-semibold fs-13">New Private Key Passphrase</label>
                                <input type="password" name="ssh_key_passphrase" class="form-control" placeholder="Leave empty to keep existing passphrase">
                                <div class="form-text">When you paste a new private key, enter its passphrase here (or leave empty if it has none).</div>
                            </div>
                        </div>

                        @include('servers.partials.privilege-fields', ['server' => $server])

                        <!-- Live SSH Test Status Alert -->
                        <div id="testResultAlert" class="mb-4" style="display: none;"></div>

                        <div class="d-flex justify-content-between align-items-center mt-4 pt-3 border-top">
                            <a href="{{ route('servers.show', $server) }}" class="btn btn-light border">Cancel</a>
                            <div class="d-flex align-items-center gap-2">
                                <button type="button" class="btn btn-outline-primary px-3" id="btnTestSsh" onclick="testSshCredentials()">
                                    <i class="ri-wifi-line align-middle me-1"></i> Test SSH Connection
                                </button>
                                <button type="submit" class="btn btn-primary px-4" id="btnSaveServer" disabled title="Run Test SSH Connection first">
                                    <i class="ri-save-line align-middle me-1"></i> Save Changes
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
    function toggleAuthFields() {
        const isPassword = document.getElementById('auth_password').checked;
        document.getElementById('password_section').style.display = isPassword ? 'block' : 'none';
        document.getElementById('key_section').style.display = isPassword ? 'none' : 'block';
        togglePrivilegeFields();
    }

    // Fields that, when changed, re-lock the Save button
    const credentialFields = [
        'input[name="ip_address"]',
        'input[name="ssh_port"]',
        'input[name="ssh_username"]',
        'input[name="ssh_password"]',
        'textarea[name="ssh_private_key"]',
        'input[name="ssh_key_passphrase"]'
    ];

    function lockSaveButton() {
        const btn = document.getElementById('btnSaveServer');
        btn.disabled = true;
        btn.title = 'Run Test SSH Connection first';
        // Reset test button too
        const btnTest = document.getElementById('btnTestSsh');
        btnTest.className = 'btn btn-outline-primary px-3';
        btnTest.innerHTML = '<i class="ri-wifi-line align-middle me-1"></i> Test SSH Connection';
        btnTest.disabled = false;
        // Hide alert
        const alertBox = document.getElementById('testResultAlert');
        alertBox.style.display = 'none';
        alertBox.innerHTML = '';
    }

    function unlockSaveButton() {
        const btn = document.getElementById('btnSaveServer');
        btn.disabled = false;
        btn.title = '';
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
        const alertBox = document.getElementById('testResultAlert');

        btnTest.disabled = true;
        btnTest.innerHTML = '<span class="spinner-border spinner-border-sm me-1"></span> Testing...';

        alertBox.style.display = 'block';
        alertBox.innerHTML = `
            <div class="alert alert-info py-2 fs-12 mb-0 d-flex align-items-center">
                <span class="spinner-border spinner-border-sm me-2 text-info"></span>
                <span>Connecting to <strong>${escapeHtml(user)}@${escapeHtml(ip)}:${escapeHtml(port)}</strong> via SSH...</span>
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
                ...privilegePayload(),
                // Lets blank secret fields be tested with the stored values (same host/user only)
                server_id: {{ $server->id }}
            })
        })
        .then(response => response.json())
        .then(data => {
            btnTest.disabled = false;
            if (data.success) {
                btnTest.className = 'btn btn-success px-3';
                btnTest.innerHTML = '<i class="ri-check-line align-middle me-1"></i> Connection Verified ✓';
                alertBox.innerHTML = `
                    <div class="alert alert-success d-flex align-items-center justify-content-between mb-0 shadow-sm border-0 py-2">
                        <div class="d-flex align-items-center">
                            <i class="ri-checkbox-circle-fill fs-20 text-success me-2"></i>
                            <div>
                                <strong class="text-success">SSH Connection Verified!</strong><br>
                                <span class="fs-12 text-muted">Detected OS: <strong>${escapeHtml(data.os)}</strong> &bull; Uptime: <strong>${escapeHtml(data.uptime)}</strong></span>
                                ${renderPrivilegeResult(data.privilege)}
                                ${renderHostKey(data.host_key)}
                            </div>
                        </div>
                    </div>
                `;
                unlockSaveButton();
            } else {
                btnTest.className = 'btn btn-outline-danger px-3';
                btnTest.innerHTML = '<i class="ri-refresh-line align-middle me-1"></i> Retry Test';
                alertBox.innerHTML = `
                    <div class="alert alert-danger d-flex align-items-start mb-0 shadow-sm border-0 py-2">
                        <i class="ri-error-warning-fill fs-20 text-danger me-2 mt-1"></i>
                        <div>
                            <strong class="text-danger">SSH Connection Failed</strong><br>
                            <span class="fs-12">${escapeHtml(data.message || (data.errors ? Object.values(data.errors).flat().join(', ') : 'Authentication error or host unreachable.'))}</span>
                        </div>
                    </div>
                `;
                // Keep Save locked on failure
                document.getElementById('btnSaveServer').disabled = true;
            }
        })
        .catch(err => {
            btnTest.disabled = false;
            btnTest.className = 'btn btn-outline-danger px-3';
            btnTest.innerHTML = '<i class="ri-refresh-line align-middle me-1"></i> Retry Test';
            alertBox.innerHTML = `<div class="alert alert-danger py-2 fs-12 mb-0">${escapeHtml(err.message || 'Connection error.')}</div>`;
            document.getElementById('btnSaveServer').disabled = true;
        });
    }

    document.addEventListener("DOMContentLoaded", function() {
        toggleAuthFields();

        // Re-lock Save whenever a credential field changes
        credentialFields.forEach(selector => {
            const el = document.querySelector(selector);
            if (el) {
                el.addEventListener('input', lockSaveButton);
                el.addEventListener('change', lockSaveButton);
            }
        });

        // Re-lock when auth type radio changes
        document.querySelectorAll('input[name="auth_type"]').forEach(radio => {
            radio.addEventListener('change', lockSaveButton);
        });

        // Re-lock when root access settings change
        privilegeFieldSelectors.forEach(selector => {
            document.querySelectorAll(selector).forEach(el => {
                el.addEventListener('input', lockSaveButton);
                el.addEventListener('change', lockSaveButton);
            });
        });
    });
</script>
@endpush
