<?php

namespace App\Services;

use App\Models\ServerScan;

/**
 * Single source of truth for the performance & security scoring rules.
 *
 * Used by the scanner to store scores and by the scoring pages to explain them.
 */
class ServerScoringService
{
    public const MAX_SCORE = 100;

    public const MIN_SCORE = 15;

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
        );
    }

    /**
     * Evaluate every scoring rule against parsed scan data.
     *
     * @return array{performance: array<int, array{name: string, status: string, penalty: int, detail: string}>, security: array<int, array{name: string, status: string, penalty: int, detail: string}>, total_deductions: int, performance_score: int, security_score: int}
     */
    public function audit(array $sys, array $nginx, array $apache, array $php, array $ssh, array $sec): array
    {
        $performance = $this->performanceChecks($sys, $nginx, $apache, $php);
        $security = $this->securityChecks($ssh, $sec);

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
    protected function performanceChecks(array $sys, array $nginx, array $apache, array $php): array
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

        if (! empty($nginx['installed'])) {
            if (empty($nginx['gzip_enabled'])) {
                $checks[] = $this->check('Nginx Gzip Compression', 'critical', 15, 'Gzip is disabled, slowing down payload transmission.');
            } else {
                $checks[] = $this->check('Nginx Gzip Compression', 'passed', 0, 'Active, compressing web content efficiently.');
            }

            if (($nginx['worker_processes'] ?? '') === '1' && ($sys['cpu_cores'] ?? 1) > 1) {
                $checks[] = $this->check('Nginx Worker Processes', 'warning', 10, 'Running only 1 worker process on a multi-core CPU.');
            }

            if (($nginx['worker_connections'] ?? 1024) < 1024) {
                $checks[] = $this->check('Nginx Worker Connections', 'warning', 10, 'Worker connections configured below 1024.');
            }
        }

        if (! empty($apache['installed'])) {
            if (($apache['mpm_mode'] ?? '') === 'prefork') {
                $checks[] = $this->check('Apache MPM Mode', 'critical', 15, 'Using legacy prefork MPM instead of event/worker.');
            }

            if ($this->isUnverified($apache, 'mod_deflate')) {
                $checks[] = $this->unverified('Apache Compression');
            } elseif (empty($apache['mod_deflate'])) {
                $checks[] = $this->check('Apache Compression', 'warning', 10, 'mod_deflate module not active.');
            }
        }

        if (! empty($php['installed'])) {
            if (empty($php['opcache_enabled'])) {
                $checks[] = $this->check('PHP Zend OPcache', 'critical', 20, 'OPcache is disabled, resulting in high latency execution.');
            } else {
                $checks[] = $this->check('PHP Zend OPcache', 'passed', 0, 'Active and caching bytecode.');
            }

            $memoryLimit = strtoupper((string) ($php['memory_limit'] ?? ''));
            if (in_array($memoryLimit, ['64M', '128M'], true)) {
                $checks[] = $this->check('PHP Memory Limit', 'warning', 5, "Constrained memory limit ({$memoryLimit}).");
            }
        }

        return $checks;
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

        return $checks;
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
     * @param  array<int, array{penalty: int}>  $checks
     */
    protected function sumDeductions(array $checks): int
    {
        return (int) array_sum(array_map(fn (array $check): int => abs($check['penalty']), $checks));
    }

    protected function clampScore(int $score): int
    {
        return max(self::MIN_SCORE, min(self::MAX_SCORE, $score));
    }
}
