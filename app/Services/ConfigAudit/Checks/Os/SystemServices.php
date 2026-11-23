<?php

namespace App\Services\ConfigAudit\Checks\Os;

use App\Services\ConfigAudit\Finding;
use App\Services\ConfigAudit\ScanFacts;

/**
 * Automatic security updates, time synchronization, mandatory access control and auditing:
 * four background protections CIS expects on every server. One rule each, reported together by name.
 */
class SystemServices extends HardeningCheck
{
    /**
     * @param  'updates'|'time'|'mac'|'audit'  $topic
     */
    public function __construct(protected string $topic) {}

    public function name(): string
    {
        return match ($this->topic) {
            'updates' => 'CIS Automatic Security Updates',
            'time' => 'CIS Time Synchronization',
            'mac' => 'CIS Mandatory Access Control',
            'audit' => 'CIS Audit Daemon',
        };
    }

    public function evaluate(ScanFacts $facts): ?Finding
    {
        if (! $facts->hasHardeningData()) {
            return null;
        }

        return match ($this->topic) {
            'updates' => $this->updates($facts),
            'time' => $this->time($facts),
            'mac' => $this->mac($facts),
            'audit' => $this->audit($facts),
        };
    }

    protected function updates(ScanFacts $facts): ?Finding
    {
        $enabled = $this->fact($facts, 'automatic_updates');
        if ($enabled === null) {
            return null;
        }
        if ($enabled) {
            return $this->passed('Security updates are installed automatically.');
        }

        return $this->failed('warning', 5, 'Security updates are not installed automatically.', $this->hardeningRecommendation(
            'warning',
            'Enable Automatic Security Updates',
            'Nothing installs security patches on its own. Between your manual updates the server stays open to known flaws.',
            $facts->isRhel() ? 'dnf-automatic not enabled' : 'unattended-upgrades not installed',
            $facts->isRhel() ? 'dnf-automatic-install.timer enabled' : 'unattended-upgrades installed',
            'Known vulnerabilities are patched within a day without anyone logging in.',
            $facts->isRhel()
                ? "dnf install -y dnf-automatic && sed -i 's/^upgrade_type.*/upgrade_type = security/' /etc/dnf/automatic.conf && systemctl enable --now dnf-automatic-install.timer"
                : 'apt-get install -y unattended-upgrades && dpkg-reconfigure -f noninteractive unattended-upgrades',
        ));
    }

    protected function time(ScanFacts $facts): ?Finding
    {
        $synchronized = $this->fact($facts, 'time_synchronized');
        if ($synchronized === null) {
            return null;
        }
        if ($synchronized) {
            return $this->passed('The system clock is synchronized with a time server.');
        }

        return $this->failed('warning', 5, 'The system clock is not synchronized with a time server.', $this->hardeningRecommendation(
            'warning',
            'Synchronize the System Clock',
            'The clock is not kept in sync by NTP. Drifting time breaks log correlation, TLS certificate checks, two-factor codes and Kerberos.',
            'NTPSynchronized = no',
            'NTPSynchronized = yes',
            'Correct timestamps in logs and working time-based logins.',
            $facts->installCommand('systemd-timesyncd', 'chrony').' && timedatectl set-ntp true'.($facts->isRhel() ? ' && systemctl enable --now chronyd' : ''),
        ));
    }

    protected function mac(ScanFacts $facts): ?Finding
    {
        $mac = $this->fact($facts, 'mac');
        if ($mac === null) {
            return null;
        }
        if (in_array($mac, ['apparmor', 'selinux-enforcing'], true)) {
            return $this->passed($mac === 'apparmor' ? 'AppArmor is active.' : 'SELinux is enforcing.');
        }

        $label = match ($mac) {
            'selinux-permissive' => 'SELinux is installed but only logs violations (permissive)',
            'selinux-disabled' => 'SELinux is disabled',
            default => 'No mandatory access control (AppArmor or SELinux) is active',
        };

        return $this->failed('warning', 5, "{$label}.", $this->hardeningRecommendation(
            'warning',
            'Enable AppArmor or SELinux',
            "{$label}. Without it, a hacked service can read and change anything its Unix user may touch.",
            $label,
            $facts->isRhel() ? 'SELinux enforcing' : 'AppArmor enabled',
            'Confines each service, so one compromised website or daemon cannot take the whole server.',
            match (true) {
                $mac === 'selinux-permissive' => "setenforce 1 && sed -i 's/^SELINUX=.*/SELINUX=enforcing/' /etc/selinux/config",
                $mac === 'selinux-disabled' => "# SELINUX is disabled: set SELINUX=enforcing in /etc/selinux/config, run 'touch /.autorelabel' and reboot. Test first, a relabel can take long.",
                $facts->isRhel() => 'dnf install -y selinux-policy-targeted policycoreutils'."\n# Then set SELINUX=enforcing in /etc/selinux/config, run 'touch /.autorelabel' and reboot.",
                default => 'apt-get install -y apparmor apparmor-utils && systemctl enable --now apparmor',
            },
        ));
    }

    protected function audit(ScanFacts $facts): ?Finding
    {
        if ($facts->hardening['auditd_active'] ?? false) {
            return $this->passed('The audit daemon (auditd) is running.');
        }

        return $this->advisory('auditd is not running, so security-relevant events (logins, file changes, privilege use) are not recorded for later review.', $this->hardeningRecommendation(
            'info',
            'Run the Linux Audit Daemon',
            'auditd is not running. It records logins, sudo use and changes to key files, which is how you find out what happened after an incident.',
            'auditd inactive',
            'auditd active',
            'Gives you a trail to investigate break-ins. It does not block attacks by itself.',
            $facts->installCommand('auditd', 'audit').' && systemctl enable --now auditd',
        ));
    }
}
