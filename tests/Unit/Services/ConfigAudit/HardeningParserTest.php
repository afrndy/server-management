<?php

namespace Tests\Unit\Services\ConfigAudit;

use App\Services\ConfigAudit\Parsers\HardeningParser;
use PHPUnit\Framework\TestCase;

class HardeningParserTest extends TestCase
{
    protected function fullOutput(): string
    {
        return implode("\n", [
            '@@sysctl',
            'kernel.randomize_va_space = 2',
            'net.ipv4.tcp_syncookies = 1',
            'net.ipv4.conf.all.accept_redirects = 1',
            'fs.suid_dumpable = 0',
            '@@sshd',
            'permitemptypasswords no',
            'x11forwarding yes',
            'maxauthtries 6',
            '@@files',
            '644 root /etc/passwd',
            '640 root /etc/shadow',
            '644 root /etc/ssh/sshd_config',
            '@@uid0',
            '@@emptypw',
            'read',
            'backup',
            '@@services',
            'vsftpd',
            'cups',
            '@@updates',
            'enabled',
            '@@timesync',
            'yes',
            '@@mac',
            'selinux Enforcing',
            '@@auditd',
            'inactive',
        ]);
    }

    public function test_every_section_is_parsed(): void
    {
        $result = (new HardeningParser)->parse($this->fullOutput());

        $this->assertSame('1', $result['sysctl']['net.ipv4.conf.all.accept_redirects']);
        $this->assertSame(['permitemptypasswords' => 'no', 'x11forwarding' => 'yes', 'maxauthtries' => '6'], $result['sshd']);
        $this->assertCount(3, $result['files']);
        $this->assertSame(['path' => '/etc/shadow', 'mode' => '640', 'owner' => 'root'], $result['files'][1]);
        $this->assertSame([], $result['extra_uid0']);
        $this->assertSame(['backup'], $result['empty_password_accounts']);
        $this->assertSame(['vsftpd', 'cups'], $result['risky_services']);
        $this->assertTrue($result['automatic_updates']);
        $this->assertTrue($result['time_synchronized']);
        $this->assertSame('selinux-enforcing', $result['mac']);
        $this->assertFalse($result['auditd_active']);
    }

    public function test_command_without_any_output_means_no_hardening_data(): void
    {
        $this->assertSame([], (new HardeningParser)->parse(''));
        $this->assertSame([], (new HardeningParser)->parse("bash: sysctl: command not found\n"));
    }

    public function test_unreadable_shadow_and_sshd_stay_unknown_instead_of_clean(): void
    {
        $result = (new HardeningParser)->parse("@@sshd\n@@emptypw\n@@uid0\n");

        $this->assertNull($result['sshd']);
        $this->assertNull($result['empty_password_accounts']);
        $this->assertSame([], $result['extra_uid0']);
        $this->assertNull($result['sysctl']);
        $this->assertNull($result['mac']);
        $this->assertNull($result['automatic_updates']);
        $this->assertNull($result['time_synchronized']);
    }

    public function test_account_names_from_the_server_are_validated_before_they_reach_fix_commands(): void
    {
        $result = (new HardeningParser)->parse("@@emptypw\nread\ngood-user\nbad;rm -rf /\n\$(reboot)\n-flag\nUPPER\nsvc\$\n");

        $this->assertSame(['good-user', 'svc$'], $result['empty_password_accounts']);
    }

    public function test_rhel_shadow_mode_000_is_kept(): void
    {
        $result = (new HardeningParser)->parse("@@files\n0 root /etc/shadow\n0 root /etc/gshadow\n");

        $this->assertSame([
            ['path' => '/etc/shadow', 'mode' => '0', 'owner' => 'root'],
            ['path' => '/etc/gshadow', 'mode' => '0', 'owner' => 'root'],
        ], $result['files']);
    }

    public function test_only_known_services_are_reported(): void
    {
        $result = (new HardeningParser)->parse("@@services\nvsftpd\nmystery-daemon\ntelnet.socket\n");

        $this->assertSame(['telnet.socket', 'vsftpd'], $result['risky_services']);
    }

    public function test_apparmor_and_missing_mac_are_recognised(): void
    {
        $this->assertSame('apparmor', (new HardeningParser)->parse("@@mac\napparmor\n")['mac']);
        $this->assertSame('none', (new HardeningParser)->parse("@@mac\nnone\n")['mac']);
        $this->assertSame('selinux-permissive', (new HardeningParser)->parse("@@mac\nselinux Permissive\n")['mac']);
    }

    public function test_command_never_reads_password_hashes_into_the_output(): void
    {
        $command = HardeningParser::command();

        $this->assertStringContainsString('awk -F: \'($2=="") {print $1}\' /etc/shadow', $command);
        $this->assertStringNotContainsString('cat /etc/shadow', $command);
    }

    public function test_mode_bits_convert_octal_strings(): void
    {
        $this->assertSame(0644, HardeningParser::modeBits('644'));
        $this->assertSame(0600, HardeningParser::modeBits('600'));
        $this->assertSame(0, HardeningParser::modeBits('000'));
    }
}
