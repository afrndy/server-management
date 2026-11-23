<?php

namespace App\Services\ConfigAudit\Parsers;

/**
 * Reads the facts behind the OS hardening checks, chosen from the CIS Benchmark for Linux servers:
 * kernel network settings, extra sshd options, permissions of account files, accounts that should
 * not exist, risky services, automatic updates, time sync, mandatory access control and auditing.
 *
 * Only names, modes and yes/no values are kept. Password hashes are never read: the shadow file is
 * only scanned for empty fields on the server.
 */
class HardeningParser
{
    /**
     * Kernel setting => the value CIS expects.
     */
    public const SYSCTL_EXPECTED = [
        'kernel.randomize_va_space' => '2',
        'net.ipv4.tcp_syncookies' => '1',
        'net.ipv4.conf.all.accept_redirects' => '0',
        'net.ipv4.conf.all.send_redirects' => '0',
        'net.ipv4.conf.all.accept_source_route' => '0',
        'fs.suid_dumpable' => '0',
    ];

    /**
     * File => the loosest mode it may have (owner must be root).
     */
    public const FILE_MAX_MODE = [
        '/etc/passwd' => 0644,
        '/etc/group' => 0644,
        '/etc/shadow' => 0640,
        '/etc/gshadow' => 0640,
        '/etc/ssh/sshd_config' => 0600,
        '/etc/crontab' => 0600,
    ];

    /**
     * Service => true when it sends passwords in clear text, false for services that only enlarge the attack surface.
     */
    public const RISKY_SERVICES = [
        'telnet.socket' => true,
        'telnet' => true,
        'rsh.socket' => true,
        'rlogin.socket' => true,
        'vsftpd' => true,
        'proftpd' => true,
        'tftpd-hpa' => true,
        'xinetd' => false,
        'avahi-daemon' => false,
        'cups' => false,
        'snmpd' => false,
    ];

    protected const SSHD_KEYS = ['permitemptypasswords', 'x11forwarding', 'maxauthtries', 'logingracetime', 'clientaliveinterval'];

    public static function command(): string
    {
        $sysctl = implode(' ', array_keys(self::SYSCTL_EXPECTED));
        $files = implode(' ', array_keys(self::FILE_MAX_MODE));
        $services = implode(' ', array_keys(self::RISKY_SERVICES));
        $sshd = implode('|', self::SSHD_KEYS);

        return implode("\n", [
            'PATH="$PATH:/usr/sbin:/sbin"',
            "echo \"@@sysctl\"; sysctl {$sysctl} 2>/dev/null",
            "echo \"@@sshd\"; sshd -T 2>/dev/null | grep -E \"^({$sshd}) \"",
            "echo \"@@files\"; stat -c '%a %U %n' {$files} 2>/dev/null",
            'echo "@@uid0"; awk -F: \'($3==0 && $1!="root") {print $1}\' /etc/passwd 2>/dev/null',
            'echo "@@emptypw"; [ -r /etc/shadow ] && { echo read; awk -F: \'($2=="") {print $1}\' /etc/shadow; }',
            "echo \"@@services\"; for s in {$services}; do systemctl is-active --quiet \"\$s\" 2>/dev/null && echo \"\$s\"; done",
            'echo "@@updates"; if command -v apt-get >/dev/null 2>&1; then '
                .'dpkg -s unattended-upgrades 2>/dev/null | grep -q "Status: install ok installed" && echo enabled || echo disabled; '
                .'else systemctl is-enabled dnf-automatic.timer dnf-automatic-install.timer 2>/dev/null | grep -qx enabled && echo enabled || echo disabled; fi',
            'echo "@@timesync"; timedatectl show -p NTPSynchronized --value 2>/dev/null',
            'echo "@@mac"; if command -v getenforce >/dev/null 2>&1; then echo "selinux $(getenforce 2>/dev/null)"; '
                .'elif command -v aa-status >/dev/null 2>&1 && aa-status --enabled >/dev/null 2>&1; then echo apparmor; else echo none; fi',
            'echo "@@auditd"; systemctl is-active auditd 2>/dev/null',
        ]);
    }

    /**
     * Empty when the command produced no output at all, so such a scan carries no hardening data
     * and gets neither findings nor "could not verify" notes.
     *
     * @return array<string, mixed>
     */
    public function parse(string $output): array
    {
        $sections = $this->sections($output);
        if ($sections === []) {
            return [];
        }

        return [
            'sysctl' => $this->parseSysctl($sections['sysctl'] ?? ''),
            'sshd' => $this->parseSshd($sections['sshd'] ?? ''),
            'files' => $this->parseFiles($sections['files'] ?? ''),
            'extra_uid0' => $this->accountNames($sections['uid0'] ?? ''),
            'empty_password_accounts' => $this->parseEmptyPasswords($sections['emptypw'] ?? ''),
            'risky_services' => array_values(array_intersect(array_keys(self::RISKY_SERVICES), $this->lines($sections['services'] ?? ''))),
            'automatic_updates' => match (trim($sections['updates'] ?? '')) {
                'enabled' => true,
                'disabled' => false,
                default => null,
            },
            'time_synchronized' => match (trim($sections['timesync'] ?? '')) {
                'yes' => true,
                'no' => false,
                default => null,
            },
            'mac' => $this->parseMac(trim($sections['mac'] ?? '')),
            'auditd_active' => trim($sections['auditd'] ?? '') === 'active',
        ];
    }

    /**
     * Kernel settings that differ from CIS, as setting => current value. Null when sysctl gave nothing.
     *
     * @return array<string, string>|null
     */
    protected function parseSysctl(string $body): ?array
    {
        $values = [];
        foreach ($this->lines($body) as $line) {
            if (preg_match('/^([\w.]+)\s*=\s*(\S+)\s*$/', $line, $m) && isset(self::SYSCTL_EXPECTED[$m[1]])) {
                $values[$m[1]] = $m[2];
            }
        }

        return $values === [] ? null : $values;
    }

    /**
     * @return array<string, string>|null
     */
    protected function parseSshd(string $body): ?array
    {
        $values = [];
        foreach ($this->lines($body) as $line) {
            $parts = preg_split('/\s+/', $line, 2);
            if (count($parts) === 2 && in_array(strtolower($parts[0]), self::SSHD_KEYS, true)) {
                $values[strtolower($parts[0])] = strtolower(trim($parts[1]));
            }
        }

        return $values === [] ? null : $values;
    }

    /**
     * `stat -c %a` drops leading zeros: /etc/shadow on RHEL (mode 000) prints as "0".
     *
     * @return array<int, array{path: string, mode: string, owner: string}>
     */
    protected function parseFiles(string $body): array
    {
        $files = [];
        foreach ($this->lines($body) as $line) {
            if (preg_match('/^([0-7]{1,4})\s+(\S+)\s+(\/\S+)$/', $line, $m) && isset(self::FILE_MAX_MODE[$m[3]])) {
                $files[] = ['path' => $m[3], 'mode' => $m[1], 'owner' => $m[2]];
            }
        }

        return $files;
    }

    /**
     * Null when /etc/shadow could not be read (no root access).
     *
     * @return array<int, string>|null
     */
    protected function parseEmptyPasswords(string $body): ?array
    {
        $lines = $this->lines($body);
        if (($lines[0] ?? '') !== 'read') {
            return null;
        }

        return $this->accountNames(implode("\n", array_slice($lines, 1)));
    }

    /**
     * Only well-formed account names are kept, because they end up in fix commands.
     *
     * @return array<int, string>
     */
    protected function accountNames(string $body): array
    {
        return array_values(array_filter(
            $this->lines($body),
            fn (string $name): bool => preg_match('/^[a-z_][a-z0-9_-]{0,31}\$?$/', $name) === 1
        ));
    }

    /**
     * @return 'apparmor'|'selinux-enforcing'|'selinux-permissive'|'selinux-disabled'|'none'|null
     */
    protected function parseMac(string $value): ?string
    {
        return match (strtolower($value)) {
            'apparmor' => 'apparmor',
            'selinux enforcing' => 'selinux-enforcing',
            'selinux permissive' => 'selinux-permissive',
            'selinux disabled' => 'selinux-disabled',
            'none' => 'none',
            default => null,
        };
    }

    /**
     * Octal mode string such as "644" to its bits.
     */
    public static function modeBits(string $mode): int
    {
        return (int) octdec($mode);
    }

    /**
     * @return array<int, string>
     */
    protected function lines(string $body): array
    {
        return array_values(array_filter(array_map('trim', preg_split('/\R/', $body)), fn (string $line): bool => $line !== ''));
    }

    /**
     * @return array<string, string>
     */
    protected function sections(string $output): array
    {
        $sections = [];
        $current = null;

        foreach (preg_split('/\R/', $output) as $line) {
            if (preg_match('/^@@(\w+)\s*$/', $line, $m)) {
                $current = $m[1];
                $sections[$current] = '';

                continue;
            }
            if ($current !== null) {
                $sections[$current] .= $line."\n";
            }
        }

        return $sections;
    }
}
