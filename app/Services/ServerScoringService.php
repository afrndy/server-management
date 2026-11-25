<?php

namespace App\Services;

use App\Models\ServerScan;
use App\Services\ConfigAudit\ConfigAuditor;
use App\Services\ConfigAudit\Finding;
use App\Services\ConfigAudit\ScanFacts;

/**
 * Single source of truth for the performance & security scoring rules.
 *
 * Used by the scanner to store scores and by the scoring pages to explain them.
 * Web server and PHP rules live in ConfigAudit checks; system, SSH and host
 * security rules are evaluated here.
 */
class ServerScoringService
{
    public const MAX_SCORE = 100;

    public const MIN_SCORE = 15;

    public const MAX_DEDUCTION_PER_CATEGORY = 30;

    public const DISK_WARNING_PERCENT = 80;

    public const DISK_CRITICAL_PERCENT = 90;

    public function __construct(protected ConfigAuditor $configAuditor = new ConfigAuditor) {}

    /**
     * Build the rule-by-rule audit breakdown for a stored scan.
     *
     * @return array{performance: array<int, array{name: string, status: string, penalty: int, detail: string}>, security: array<int, array{name: string, status: string, penalty: int, detail: string}>, total_deductions: int, performance_score: int, security_score: int}
     */
    public function auditScan(?ServerScan $scan): array
    {
        if (! $scan) {
            return [
                'performance' => [],
                'security' => [],
                'total_deductions' => 0,
                'performance_score' => 0,
                'security_score' => 0,
            ];
        }

        return $this->audit(
            $scan->system_config ?? [],
            $scan->nginx_config ?? [],
            $scan->apache_config ?? [],
            $scan->php_config ?? [],
            $scan->ssh_config ?? [],
            $scan->security_config ?? [],
            $scan->database_config ?? [],
            $scan->hardening_config ?? [],
        );
    }

    /**
     * Evaluate every scoring rule against parsed scan data.
     *
     * @return array{performance: array<int, array{name: string, status: string, penalty: int, detail: string}>, security: array<int, array{name: string, status: string, penalty: int, detail: string}>, total_deductions: int, performance_score: int, security_score: int}
     */
    public function audit(array $sys, array $nginx, array $apache, array $php, array $ssh, array $sec, array $database = [], array $hardening = []): array
    {
        $findings = $this->configAuditor->run(new ScanFacts($sys, $nginx, $apache, $php, $database, $hardening));
        $toEntries = fn (string $pillar): array => array_map(
            fn (Finding $finding): array => $finding->toScoreEntry(),
            ConfigAuditor::forPillar($findings, $pillar)
        );

        $performance = [...$this->tagCategory($this->performanceChecks($sys), 'system'), ...$toEntries('performance')];
        $security = [...$this->securityChecks($ssh, $sec), ...$toEntries('security')];

        $performanceDeductions = $this->sumDeductions($performance);
        $securityDeductions = $this->sumDeductions($security);

        return [
            'performance' => $performance,
            'security' => $security,
            'total_deductions' => $performanceDeductions + $securityDeductions,
            'performance_score' => $this->clampScore(self::MAX_SCORE - $performanceDeductions),
            'security_score' => $this->clampScore(self::MAX_SCORE - $securityDeductions),
        ];
    }

    /**
     * @return array<int, array{name: string, status: string, penalty: int, detail: string}>
     */
    protected function performanceChecks(array $sys): array
    {
        $checks = [];
        $ramTotal = (int) ($sys['ram_total_mb'] ?? 0);

        if ($ramTotal > 0) {
            $ramPct = (($sys['ram_used_mb'] ?? 0) / $ramTotal) * 100;
            $ramPctLabel = (int) round($ramPct);

            if ($ramPct > 90) {
                $checks[] = $this->check('High Memory Usage', 'critical', 20, "RAM at {$ramPctLabel}% utilization (exceeds 90% threshold).");
            } elseif ($ramPct > 80) {
                $checks[] = $this->check('Elevated Memory Usage', 'warning', 10, "RAM at {$ramPctLabel}% utilization.");
            } else {
                $checks[] = $this->check('Memory Usage', 'passed', 0, "RAM at {$ramPctLabel}% (Healthy).");
            }
        }

        if (($sys['swap_total_mb'] ?? 0) == 0 && $ramTotal < 4096) {
            $checks[] = $this->check('Swap Memory', 'warning', 10, 'No swap allocated on a system with < 4GB RAM.');
        } else {
            $checks[] = $this->check('Swap Memory Allocation', 'passed', 0, 'Adequate swap configured or sufficient RAM.');
        }

        $diskPercent = self::diskPercent($sys);
        if ($diskPercent !== null) {
            if ($diskPercent > self::DISK_CRITICAL_PERCENT) {
                $checks[] = $this->check('Disk Usage (/)', 'critical', 20, "Root filesystem at {$diskPercent}% (exceeds ".self::DISK_CRITICAL_PERCENT.'% threshold).');
            } elseif ($diskPercent > self::DISK_WARNING_PERCENT) {
                $checks[] = $this->check('Disk Usage (/)', 'warning', 10, "Root filesystem at {$diskPercent}%.");
            } else {
                $checks[] = $this->check('Disk Usage (/)', 'passed', 0, "Root filesystem at {$diskPercent}% (Healthy).");
            }
        }

        return $checks;
    }

    /**
     * Used space of the root filesystem in percent, from the "85%" that df reports.
     * Null when the scan has no disk data (older scans, or df gave nothing).
     *
     * @param  array<string, mixed>  $sys
     */
    public static function diskPercent(array $sys): ?int
    {
        if ((float) ($sys['disk_total_gb'] ?? 0) <= 0 || ! preg_match('/^(\d{1,3})%?$/', trim((string) ($sys['disk_percent'] ?? '')), $m)) {
            return null;
        }

        return (int) $m[1];
    }

    /**
     * @return array<int, array{name: string, status: string, penalty: int, detail: string}>
     */
    protected function securityChecks(array $ssh, array $sec): array
    {
        $checks = [];

        if ($this->isUnverified($ssh, 'permit_root_login')) {
            $checks[] = $this->unverified('SSH Root Login');
        } elseif (($ssh['permit_root_login'] ?? 'yes') === 'yes') {
            $checks[] = $this->check('SSH Root Login', 'critical', 20, 'Direct SSH root login is allowed.');
        } else {
            $checks[] = $this->check('SSH Root Login', 'passed', 0, 'Direct root login is disabled (Hardened).');
        }

        if ($this->isUnverified($ssh, 'password_authentication')) {
            $checks[] = $this->unverified('SSH Password Authentication');
        } elseif (($ssh['password_authentication'] ?? 'yes') === 'yes') {
            $checks[] = $this->check('SSH Password Authentication', 'warning', 15, 'Password authentication is allowed instead of public keys.');
        } else {
            $checks[] = $this->check('SSH Public Key Auth', 'passed', 0, 'Enforced key-based authentication.');
        }

        $sshPort = (int) ($ssh['port'] ?? 22);
        if (! empty($ssh['is_default_port']) || $sshPort === 22) {
            $checks[] = $this->check('SSH Default Port 22', 'warning', 10, 'Exposed on standard port 22, attractive to automated scanners.');
        } else {
            $checks[] = $this->check('SSH Custom Port', 'passed', 0, "Running on custom port {$sshPort}.");
        }

        if ($this->isUnverified($sec, 'firewall_active')) {
            $checks[] = $this->unverified('Host Firewall (UFW / Firewalld)');
        } elseif (empty($sec['firewall_active'])) {
            $checks[] = $this->check('Host Firewall (UFW / Firewalld)', 'critical', 25, 'No active firewall detected protecting ports.');
        } else {
            $checks[] = $this->check('Host Firewall', 'passed', 0, ($sec['firewall_type'] ?? 'Firewall').' is active & enforcing packet rules.');
        }

        if (empty($sec['fail2ban_active'])) {
            $checks[] = $this->check('Fail2ban Brute-Force Protection', 'warning', 15, 'Fail2ban daemon is not running.');
        } else {
            $checks[] = $this->check('Fail2ban Brute-Force Shield', 'passed', 0, 'Active, banning malicious repeated IP attempts.');
        }

        $pending = (int) ($sec['pending_security_updates'] ?? 0);
        if ($pending > 5) {
            $checks[] = $this->check('OS Security Patches', 'warning', 15, "{$pending} unpatched security packages detected.");
        } else {
            $checks[] = $this->check('OS Security Patches', 'passed', 0, 'Operating system has no significant security backlog.');
        }

        return array_map(
            fn (array $check): array => $check + ['category' => str_starts_with($check['name'], 'SSH') ? 'ssh' : 'host'],
            $checks
        );
    }

    /**
     * @param  array<int, array<string, mixed>>  $checks
     * @return array<int, array<string, mixed>>
     */
    protected function tagCategory(array $checks, string $category): array
    {
        return array_map(fn (array $check): array => $check + ['category' => $category], $checks);
    }

    /**
     * @return array{name: string, status: string, penalty: int, detail: string}
     */
    protected function check(string $name, string $status, int $deduction, string $detail): array
    {
        return ['name' => $name, 'status' => $status, 'penalty' => -$deduction, 'detail' => $detail];
    }

    /**
     * A value explicitly stored as null means the scan could not read it (no root access).
     * A missing key (older scans) keeps the previous default behaviour.
     */
    public function isUnverified(array $config, string $key): bool
    {
        return array_key_exists($key, $config) && $config[$key] === null;
    }

    /**
     * @return array{name: string, status: string, penalty: int, detail: string}
     */
    protected function unverified(string $name): array
    {
        return ['name' => $name, 'status' => 'unknown', 'penalty' => 0, 'detail' => 'Could not be verified: requires root access (configure sudo/su in the server settings).'];
    }

    /**
     * Points lost are capped per category, so one area with many findings
     * cannot push the score to the floor on its own.
     *
     * @param  array<int, array{penalty: int, category?: string}>  $checks
     */
    protected function sumDeductions(array $checks): int
    {
        $perCategory = [];
        foreach ($checks as $check) {
            $category = $check['category'] ?? 'general';
            $perCategory[$category] = ($perCategory[$category] ?? 0) + abs($check['penalty']);
        }

        return (int) array_sum(array_map(
            fn (int $points): int => min($points, self::MAX_DEDUCTION_PER_CATEGORY),
            $perCategory
        ));
    }

    protected function clampScore(int $score): int
    {
        return max(self::MIN_SCORE, min(self::MAX_SCORE, $score));
    }
}
