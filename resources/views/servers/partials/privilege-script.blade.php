{{-- Client-side helpers for partials/privilege-fields.blade.php --}}
<script>
    function escapeHtml(value) {
        return String(value ?? '').replace(/[&<>"']/g, ch => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[ch]));
    }

    function selectedPrivilegeMode() {
        const checked = document.querySelector('input[name="privilege_mode"]:checked');
        return checked ? checked.value : 'auto';
    }

    function togglePrivilegeFields() {
        const mode = selectedPrivilegeMode();
        const authIsPassword = document.getElementById('auth_password').checked;
        const useSshPassword = document.getElementById('sudo_use_ssh_password');

        document.getElementById('privilege_auto_hint').style.display = mode === 'auto' ? 'block' : 'none';
        document.getElementById('privilege_sudo_section').style.display = mode === 'sudo' ? 'block' : 'none';
        // "Same as SSH password" only makes sense when logging in with a password.
        document.getElementById('sudo_use_ssh_password_wrapper').style.display = authIsPassword ? 'block' : 'none';

        const needsPassword = mode === 'su' || (mode === 'sudo' && (!authIsPassword || !useSshPassword.checked));
        document.getElementById('privilege_password_section').style.display = needsPassword ? 'block' : 'none';

        const label = document.getElementById('privilege_password_label');
        const hint = document.getElementById('privilege_password_hint');
        if (mode === 'su') {
            label.textContent = 'Root password';
            hint.textContent = 'Used for "su root". Stored encrypted.';
        } else {
            label.textContent = 'sudo password';
            hint.textContent = 'Leave empty if this user has passwordless sudo (NOPASSWD). Stored encrypted.';
        }
    }

    function privilegePayload() {
        return {
            privilege_mode: selectedPrivilegeMode(),
            sudo_use_ssh_password: document.getElementById('sudo_use_ssh_password').checked ? 1 : 0,
            privilege_password: document.querySelector('input[name="privilege_password"]').value
        };
    }

    function renderHostKey(hostKey) {
        if (!hostKey) {
            return '';
        }

        return `<div class="fs-11 mt-1 text-muted"><i class="ri-fingerprint-line me-1"></i> Host key: <span class="font-monospace">${escapeHtml(hostKey.algorithm)} ${escapeHtml(hostKey.fingerprint)}</span></div>`;
    }

    function renderPrivilegeResult(privilege) {
        if (!privilege) {
            return '';
        }

        const user = escapeHtml(privilege.user);
        const labels = {root: 'logged in as root', sudo: 'via sudo', su: 'via su'};

        if (privilege.ok) {
            return `<div class="fs-12 mt-1 text-success"><i class="ri-shield-check-line me-1"></i> Root access OK (${labels[privilege.method] || escapeHtml(privilege.method)}) &bull; user <strong>${user}</strong></div>`;
        }

        const tone = privilege.failed ? 'text-danger' : 'text-warning';
        return `<div class="fs-12 mt-1 ${tone}"><i class="ri-error-warning-line me-1"></i> No root access: ${escapeHtml(privilege.message || 'the scan will run as a regular user.')}</div>`;
    }

    const privilegeFieldSelectors = [
        'input[name="privilege_mode"]',
        'input[name="sudo_use_ssh_password"]',
        'input[name="privilege_password"]'
    ];
</script>
