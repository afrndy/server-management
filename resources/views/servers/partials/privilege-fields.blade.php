{{--
    Root access settings for scans. Used by servers/create and servers/edit.
    Expects optional $server (edit form). Script helpers live in the parent page.
--}}
@php
    $currentMode = old('privilege_mode', $server->privilege_mode ?? 'auto');
    $currentUseSshPassword = old('sudo_use_ssh_password', ($server->sudo_use_ssh_password ?? true) ? '1' : '0') === '1';
    $hasStoredPrivilegePassword = isset($server) && ! empty($server->privilege_password);
@endphp

<div class="mb-4 p-3 rounded border bg-light">
    <label class="form-label fw-semibold mb-1">
        <i class="ri-shield-user-line text-primary me-1"></i> Root Access for Scans
    </label>
    <div class="form-text mt-0 mb-2">
        Some checks (firewall, SSH configuration, system logs) require root access.
        If the SSH user is not <code>root</code>, choose how to elevate privileges.
    </div>

    <div class="d-flex flex-wrap gap-4 mb-2">
        <div class="form-check">
            <input class="form-check-input" type="radio" name="privilege_mode" id="privilege_auto" value="auto" {{ $currentMode === 'auto' ? 'checked' : '' }} onchange="togglePrivilegeFields()">
            <label class="form-check-label fw-medium" for="privilege_auto">Automatic</label>
        </div>
        <div class="form-check">
            <input class="form-check-input" type="radio" name="privilege_mode" id="privilege_sudo" value="sudo" {{ $currentMode === 'sudo' ? 'checked' : '' }} onchange="togglePrivilegeFields()">
            <label class="form-check-label fw-medium" for="privilege_sudo">sudo</label>
        </div>
        <div class="form-check">
            <input class="form-check-input" type="radio" name="privilege_mode" id="privilege_su" value="su" {{ $currentMode === 'su' ? 'checked' : '' }} onchange="togglePrivilegeFields()">
            <label class="form-check-label fw-medium" for="privilege_su">su (root password)</label>
        </div>
    </div>
    @error('privilege_mode')
        <div class="text-danger fs-12 mb-2">{{ $message }}</div>
    @enderror

    <div id="privilege_auto_hint" class="fs-12 text-muted">
        Used directly if the SSH user is <code>root</code> or has passwordless sudo. Otherwise the scan runs as a regular user and some checks are marked "Not verified".
    </div>

    <div id="privilege_sudo_section" style="display: none;">
        <div class="form-check mb-2" id="sudo_use_ssh_password_wrapper">
            <input type="hidden" name="sudo_use_ssh_password" value="0">
            <input class="form-check-input" type="checkbox" name="sudo_use_ssh_password" id="sudo_use_ssh_password" value="1" {{ $currentUseSshPassword ? 'checked' : '' }} onchange="togglePrivilegeFields()">
            <label class="form-check-label" for="sudo_use_ssh_password">sudo password is the same as the SSH password</label>
        </div>
    </div>

    <div id="privilege_password_section" style="display: none;">
        <label class="form-label fw-semibold fs-13" id="privilege_password_label">sudo password</label>
        <input type="password" name="privilege_password" autocomplete="new-password"
               class="form-control @error('privilege_password') is-invalid @enderror"
               placeholder="{{ $hasStoredPrivilegePassword ? 'Leave empty to keep the stored password' : '' }}">
        @error('privilege_password')
            <div class="invalid-feedback">{{ $message }}</div>
        @enderror
        <div class="form-text" id="privilege_password_hint"></div>
    </div>
</div>
