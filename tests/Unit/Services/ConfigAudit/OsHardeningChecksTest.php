<?php

namespace Tests\Unit\Services\ConfigAudit;

use App\Services\ConfigAudit\ConfigAuditor;
use App\Services\ConfigAudit\Finding;
use App\Services\ConfigAudit\ScanFacts;
use PHPUnit\Framework\TestCase;

class OsHardeningChecksTest extends TestCase
{
    /**
     * @param  array<string, mixed>  $hardening
     * @return array<string, Finding>
     */
    protected function audit(array $hardening, string $osFamily = 'debian'): array
    {
        $system = ['ram_total_mb' => 8000, 'ram_used_mb' => 1000, 'os_family' => $osFamily];
        $findings = [];
        foreach ((new ConfigAuditor)->run(new ScanFacts($system, [], [], [], [], $hardening)) as $finding) {
            $findings[$finding->name] = $finding;
        }

        return $findings;
    }

    /**
     * @param  array<string, mixed>  $overrides
     * @return array<string, mixed>
     */
    protected function clean(array $overrides = []): array
    {
        return $overrides + [
            'sysctl' => [
                'kernel.randomize_va_space' => '2', 'net.ipv4.tcp_syncookies' => '1', 'net.ipv4.conf.all.accept_redirects' => '0',
                'net.ipv4.conf.all.send_redirects' => '0', 'net.ipv4.conf.all.accept_source_route' => '0', 'fs.suid_dumpable' => '0',
            ],
            'sshd' => ['permitemptypasswords' => 'no', 'x11forwarding' => 'no', 'maxauthtries' => '4'],
            'files' => [
                ['path' => '/etc/passwd', 'mode' => '644', 'owner' => 'root'],
                ['path' => '/etc/shadow', 'mode' => '640', 'owner' => 'root'],
                ['path' => '/etc/ssh/sshd_config', 'mode' => '600', 'owner' => 'root'],
            ],
            'extra_uid0' => [],
            'empty_password_accounts' => [],
            'risky_services' => [],
            'automatic_updates' => true,
            'time_synchronized' => true,
            'mac' => 'apparmor',
            'auditd_active' => true,
        ];
    }

    public function test_scans_without_hardening_data_get_no_cis_findings(): void
    {
        $cisFindings = array_filter(array_keys($this->audit([])), fn (string $name): bool => str_starts_with($name, 'CIS '));

        $this->assertSame([], $cisFindings);
    }

    public function test_a_clean_server_passes_every_cis_check(): void
    {
        $findings = array_filter($this->audit($this->clean()), fn (Finding $finding): bool => str_starts_with($finding->name, 'CIS '));

        $this->assertCount(9, $findings);
        foreach ($findings as $finding) {
            $this->assertSame('passed', $finding->status, $finding->name);
            $this->assertSame(0, $finding->deduction);
        }
    }

    public function test_wrong_kernel_settings_are_listed_and_fixed_through_a_sysctl_drop_in(): void
    {
        $sysctl = $this->clean()['sysctl'];
        $sysctl['net.ipv4.conf.all.accept_redirects'] = '1';
        $sysctl['net.ipv4.tcp_syncookies'] = '0';

        $finding = $this->audit($this->clean(['sysctl' => $sysctl]))['CIS Kernel Network Hardening'];

        $this->assertSame('warning', $finding->status);
        $this->assertSame(5, $finding->deduction);
        $this->assertSame('hardening', $finding->recommendation['category']);
        $this->assertStringContainsString('/etc/sysctl.d/99-server-hardening.conf', $finding->recommendation['fix_command']);
        $this->assertStringContainsString('net.ipv4.tcp_syncookies = 1', $finding->recommendation['fix_command']);
    }

    public function test_three_or_more_wrong_kernel_settings_cost_more(): void
    {
        $sysctl = ['kernel.randomize_va_space' => '0', 'net.ipv4.tcp_syncookies' => '0', 'fs.suid_dumpable' => '2'];

        $this->assertSame(10, $this->audit($this->clean(['sysctl' => $sysctl]))['CIS Kernel Network Hardening']->deduction);
    }

    public function test_empty_ssh_passwords_are_critical_and_fixed_with_a_first_sorting_drop_in(): void
    {
        $finding = $this->audit($this->clean(['sshd' => ['permitemptypasswords' => 'yes']]))['CIS SSH Daemon Options'];

        $this->assertSame('critical', $finding->status);
        $this->assertSame(20, $finding->deduction);
        $this->assertStringContainsString('/etc/ssh/sshd_config.d/00-server-hardening.conf', $finding->recommendation['fix_command']);
        $this->assertStringContainsString("echo 'PermitEmptyPasswords no'", $finding->recommendation['fix_command']);
        $this->assertStringContainsString('sshd -t', $finding->recommendation['fix_command']);
    }

    public function test_x11_forwarding_and_many_auth_tries_are_a_small_warning(): void
    {
        $finding = $this->audit($this->clean(['sshd' => ['permitemptypasswords' => 'no', 'x11forwarding' => 'yes', 'maxauthtries' => '6']]))['CIS SSH Daemon Options'];

        $this->assertSame('warning', $finding->status);
        $this->assertSame(5, $finding->deduction);
        $this->assertStringContainsString('X11Forwarding yes', $finding->detail);
        $this->assertStringContainsString('MaxAuthTries 6', $finding->detail);
    }

    public function test_world_readable_shadow_is_critical(): void
    {
        $files = [['path' => '/etc/shadow', 'mode' => '644', 'owner' => 'root'], ['path' => '/etc/passwd', 'mode' => '644', 'owner' => 'root']];

        $finding = $this->audit($this->clean(['files' => $files]))['CIS Account File Permissions'];

        $this->assertSame('critical', $finding->status);
        $this->assertSame(20, $finding->deduction);
        $this->assertStringContainsString('chmod 640 /etc/shadow', $finding->recommendation['fix_command']);
        $this->assertStringNotContainsString('/etc/passwd', $finding->recommendation['fix_command']);
    }

    public function test_group_readable_shadow_is_allowed_but_wrong_owner_is_not(): void
    {
        $ok = $this->audit($this->clean(['files' => [['path' => '/etc/shadow', 'mode' => '640', 'owner' => 'root']]]))['CIS Account File Permissions'];
        $rhel = $this->audit($this->clean(['files' => [['path' => '/etc/shadow', 'mode' => '000', 'owner' => 'root']]]), 'rhel')['CIS Account File Permissions'];
        $owner = $this->audit($this->clean(['files' => [['path' => '/etc/crontab', 'mode' => '600', 'owner' => 'bob']]]))['CIS Account File Permissions'];

        $this->assertSame('passed', $ok->status);
        $this->assertSame('passed', $rhel->status);
        $this->assertSame('warning', $owner->status);
        $this->assertSame(5, $owner->deduction);
    }

    public function test_empty_password_accounts_are_locked_with_quoted_names(): void
    {
        $finding = $this->audit($this->clean(['empty_password_accounts' => ['backup', 'svc$']]))['CIS Risky Accounts'];

        $this->assertSame('critical', $finding->status);
        $this->assertSame(25, $finding->deduction);
        $this->assertStringContainsString("passwd -l 'backup'", $finding->recommendation['fix_command']);
        $this->assertStringContainsString("passwd -l 'svc\$'", $finding->recommendation['fix_command']);
    }

    public function test_extra_uid_zero_accounts_get_an_inspection_fix_and_no_automatic_delete(): void
    {
        $finding = $this->audit($this->clean(['extra_uid0' => ['toor']]))['CIS Risky Accounts'];

        $this->assertSame('critical', $finding->status);
        $this->assertStringNotContainsString('userdel toor', $finding->recommendation['fix_command'] ?? '');
        $this->assertStringContainsString('Review each account', $finding->recommendation['fix_command']);
    }

    public function test_unreadable_shadow_does_not_pass_the_accounts_check_and_is_reported_once(): void
    {
        $findings = $this->audit($this->clean(['empty_password_accounts' => null, 'sshd' => null]));

        $this->assertArrayNotHasKey('CIS Risky Accounts', $findings);
        $this->assertArrayNotHasKey('CIS SSH Daemon Options', $findings);
        $this->assertSame('unknown', $findings['CIS Root-Only Settings']->status);
        $this->assertSame(0, $findings['CIS Root-Only Settings']->deduction);
    }

    public function test_cleartext_services_are_critical_and_others_only_a_warning(): void
    {
        $cleartext = $this->audit($this->clean(['risky_services' => ['telnet.socket', 'cups']]))['CIS Unnecessary Network Services'];
        $other = $this->audit($this->clean(['risky_services' => ['cups']]))['CIS Unnecessary Network Services'];

        $this->assertSame('critical', $cleartext->status);
        $this->assertSame(15, $cleartext->deduction);
        $this->assertStringContainsString('systemctl disable --now telnet.socket && systemctl disable --now cups', $cleartext->recommendation['fix_command']);
        $this->assertSame('warning', $other->status);
        $this->assertSame(5, $other->deduction);
    }

    public function test_automatic_updates_fix_follows_the_os_family(): void
    {
        $debian = $this->audit($this->clean(['automatic_updates' => false]))['CIS Automatic Security Updates'];
        $rhel = $this->audit($this->clean(['automatic_updates' => false]), 'rhel')['CIS Automatic Security Updates'];

        $this->assertStringContainsString('unattended-upgrades', $debian->recommendation['fix_command']);
        $this->assertStringContainsString('dnf-automatic-install.timer', $rhel->recommendation['fix_command']);
    }

    public function test_unsynchronized_clock_is_a_warning(): void
    {
        $finding = $this->audit($this->clean(['time_synchronized' => false]))['CIS Time Synchronization'];

        $this->assertSame('warning', $finding->status);
        $this->assertStringContainsString('timedatectl set-ntp true', $finding->recommendation['fix_command']);
    }

    public function test_unknown_time_and_update_state_produce_no_finding(): void
    {
        $findings = $this->audit($this->clean(['time_synchronized' => null, 'automatic_updates' => null]));

        $this->assertArrayNotHasKey('CIS Time Synchronization', $findings);
        $this->assertArrayNotHasKey('CIS Automatic Security Updates', $findings);
    }

    public function test_selinux_states_get_different_fixes(): void
    {
        $permissive = $this->audit($this->clean(['mac' => 'selinux-permissive']), 'rhel')['CIS Mandatory Access Control'];
        $disabled = $this->audit($this->clean(['mac' => 'selinux-disabled']), 'rhel')['CIS Mandatory Access Control'];
        $none = $this->audit($this->clean(['mac' => 'none']))['CIS Mandatory Access Control'];
        $enforcing = $this->audit($this->clean(['mac' => 'selinux-enforcing']), 'rhel')['CIS Mandatory Access Control'];

        $this->assertStringContainsString('setenforce 1', $permissive->recommendation['fix_command']);
        $this->assertStringNotContainsString('setenforce', $disabled->recommendation['fix_command']);
        $this->assertStringContainsString('autorelabel', $disabled->recommendation['fix_command']);
        $this->assertStringContainsString('apparmor', $none->recommendation['fix_command']);
        $this->assertSame('passed', $enforcing->status);
    }

    public function test_inactive_auditd_is_advice_without_points(): void
    {
        $finding = $this->audit($this->clean(['auditd_active' => false]))['CIS Audit Daemon'];

        $this->assertSame('info', $finding->status);
        $this->assertSame(0, $finding->deduction);
        $this->assertStringContainsString('apt-get install -y auditd', $finding->recommendation['fix_command']);
    }
}
