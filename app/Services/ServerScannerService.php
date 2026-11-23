<?php

namespace App\Services;

use App\Models\Server;
use App\Models\ServerScan;
use Carbon\Carbon;
use Exception;

class ServerScannerService
{
    public function __construct(
        protected SshService $sshService,
        protected RecommendationEngineService $recommendationEngine,
        protected ServerLogAnalyzerService $logAnalyzer,
        protected ServerScoringService $scoringService
    ) {}

    /**
     * Run full scan on the server.
     */
    public function scan(Server $server): ServerScan
    {
        try {
            $this->sshService->connect($server);
            $privilege = $this->sshService->resolvePrivilege();
            $isElevated = $privilege['method'] !== 'none';
            $raw = [];

            // 1. System specs & metrics
            $raw['os_release'] = $this->sshService->execute('cat /etc/os-release 2>/dev/null');
            $raw['uname'] = $this->sshService->execute('uname -a 2>/dev/null');
            $raw['uptime'] = $this->sshService->execute('uptime 2>/dev/null');
            $raw['nproc'] = $this->sshService->execute('nproc 2>/dev/null');
            $raw['free_m'] = $this->sshService->execute('free -m 2>/dev/null');
            $raw['df_k'] = $this->sshService->execute('df -kP / 2>/dev/null');
            $raw['cpu_info'] = $this->sshService->execute('lscpu 2>/dev/null | grep "Model name" | head -n 1');

            // 2. Nginx inspection
            $raw['nginx_v'] = $this->sshService->execute('nginx -v 2>&1');
            $raw['nginx_status'] = $this->sshService->execute('systemctl is-active nginx 2>/dev/null');
            $raw['nginx_test'] = $this->sshService->executePrivileged('nginx -t 2>&1');
            $raw['nginx_conf'] = $this->sshService->execute('cat /etc/nginx/nginx.conf 2>/dev/null | grep -v "^[[:space:]]*#" | grep -v "^$"');
            $raw['nginx_workers'] = $this->sshService->execute('grep -r "worker_processes" /etc/nginx/ 2>/dev/null | head -n 1');
            $raw['nginx_connections'] = $this->sshService->execute('grep -r "worker_connections" /etc/nginx/ 2>/dev/null | head -n 1');
            $raw['nginx_gzip'] = $this->sshService->execute('grep -r "gzip " /etc/nginx/ 2>/dev/null | head -n 3');
            $raw['nginx_keepalive'] = $this->sshService->execute('grep -r "keepalive_timeout" /etc/nginx/ 2>/dev/null | head -n 1');
            $raw['nginx_client_max'] = $this->sshService->execute('grep -r "client_max_body_size" /etc/nginx/ 2>/dev/null | head -n 1');
            $raw['nginx_buffers'] = $this->sshService->execute('grep -r "fastcgi_buffer" /etc/nginx/ 2>/dev/null | head -n 3');

            // 3. Apache inspection
            $raw['apache_v'] = $this->sshService->execute('apache2 -v 2>/dev/null || httpd -v 2>/dev/null');
            $raw['apache_status'] = $this->sshService->execute('systemctl is-active apache2 2>/dev/null || systemctl is-active httpd 2>/dev/null');
            $raw['apache_modules'] = $this->sshService->executePrivileged('apache2ctl -M 2>/dev/null || httpd -M 2>/dev/null');
            $raw['apache_conf'] = $this->sshService->execute('grep -E -i "KeepAlive|MaxRequestWorkers" /etc/apache2/apache2.conf /etc/httpd/conf/httpd.conf 2>/dev/null');

            // 4. PHP inspection
            $raw['php_v'] = $this->sshService->execute('php -v 2>/dev/null | head -n 1');
            $raw['php_opcache'] = $this->sshService->execute('php -i 2>/dev/null | grep -i "opcache.enable =>" | head -n 1');
            $raw['php_memory'] = $this->sshService->execute('php -i 2>/dev/null | grep -i "memory_limit =>" | head -n 1');
            $raw['php_exec_time'] = $this->sshService->execute('php -i 2>/dev/null | grep -i "max_execution_time =>" | head -n 1');
            $raw['php_upload'] = $this->sshService->execute('php -i 2>/dev/null | grep -i "upload_max_filesize =>" | head -n 1');
            $raw['php_fpm_status'] = $this->sshService->execute('systemctl list-units --type=service --state=running 2>/dev/null | grep php');

            // 5. SSH & Security inspection
            // As root, `sshd -T` prints the effective config (drop-ins and Match defaults resolved).
            // Errors are kept (2>&1) so unreadable files are detected instead of silently ignored.
            $raw['sshd_config'] = $isElevated
                ? $this->sshService->executePrivileged('sshd -T 2>/dev/null | grep -E -i "^(permitrootlogin|passwordauthentication|port|pubkeyauthentication|maxauthtries) "')
                : $this->sshService->execute('grep -E -i "^[[:space:]]*(PermitRootLogin|PasswordAuthentication|Port|PubkeyAuthentication|MaxAuthTries)" $(ls /etc/ssh/sshd_config.d/*.conf 2>/dev/null) /etc/ssh/sshd_config 2>&1');
            if ($isElevated && $raw['sshd_config'] === '') {
                $raw['sshd_config'] = $this->sshService->executePrivileged('grep -E -i "^[[:space:]]*(PermitRootLogin|PasswordAuthentication|Port|PubkeyAuthentication|MaxAuthTries)" $(ls /etc/ssh/sshd_config.d/*.conf 2>/dev/null) /etc/ssh/sshd_config 2>&1');
            }
            $raw['ufw_status'] = $this->sshService->executePrivileged('which ufw >/dev/null 2>&1 && ufw status 2>&1 || echo "not_installed"');
            $raw['firewalld_status'] = $this->sshService->executePrivileged('which firewall-cmd >/dev/null 2>&1 && firewall-cmd --state 2>&1 || echo "not_installed"');
            $raw['fail2ban_status'] = $this->sshService->execute('systemctl is-active fail2ban 2>/dev/null || echo "inactive"');
            $raw['open_ports'] = $this->sshService->executePrivileged('ss -tulpn 2>/dev/null | head -n 25 || netstat -tulpn 2>/dev/null | head -n 25');
            // Debian/Ubuntu: count "Inst" lines from a security pocket. RHEL family: dnf/yum updateinfo (needs root for metadata).
            $raw['security_updates'] = $this->sshService->executePrivileged(
                'if command -v apt-get >/dev/null 2>&1; then apt-get -s upgrade 2>/dev/null | grep -i "^Inst.*security" | wc -l; '
                .'elif command -v dnf >/dev/null 2>&1; then dnf -q updateinfo list --security 2>/dev/null | grep -c .; '
                .'elif command -v yum >/dev/null 2>&1; then yum -q updateinfo list security 2>/dev/null | grep -c .; '
                .'else echo 0; fi'
            );

            // Process parsed structures
            $parsedSystem = $this->parseSystem($raw);
            $parsedNginx = $this->parseNginx($raw);
            $parsedApache = $this->parseApache($raw);
            $parsedPhp = $this->parsePhp($raw);
            $parsedSsh = $this->parseSsh($raw, (int) $server->ssh_port);
            $parsedSecurity = $this->parseSecurity($raw);
            $incompleteChecks = $this->collectIncompleteChecks($parsedNginx, $parsedApache, $parsedSsh, $parsedSecurity);

            // Determine web server type
            $webServerType = 'none';
            if ($parsedNginx['installed'] && $parsedApache['installed']) {
                $webServerType = 'both';
            } elseif ($parsedNginx['installed']) {
                $webServerType = 'nginx';
            } elseif ($parsedApache['installed']) {
                $webServerType = 'apache';
            }

            // Calculate Scores
            $audit = $this->scoringService->audit($parsedSystem, $parsedNginx, $parsedApache, $parsedPhp, $parsedSsh, $parsedSecurity);
            $scores = [
                'performance' => $audit['performance_score'],
                'security' => $audit['security_score'],
            ];

            // Save Scan
            $scan = ServerScan::create([
                'server_id' => $server->id,
                'scanned_at' => Carbon::now(),
                'system_config' => $parsedSystem,
                'nginx_config' => $parsedNginx,
                'apache_config' => $parsedApache,
                'php_config' => $parsedPhp,
                'ssh_config' => $parsedSsh,
                'security_config' => $parsedSecurity,
                'raw_output' => $raw,
                'performance_score' => $scores['performance'],
                'security_score' => $scores['security'],
                'privilege_method' => $privilege['method'],
                'privilege_error' => $privilege['message'],
                'incomplete_checks' => $incompleteChecks,
            ]);

            // Update Server summary
            $server->update([
                'status' => 'online',
                'last_scanned_at' => Carbon::now(),
                'last_error' => null,
                'os_info' => $parsedSystem['os_name'] ?? 'Linux',
                'cpu_cores' => $parsedSystem['cpu_cores'] ?? 1,
                'ram_total_mb' => $parsedSystem['ram_total_mb'] ?? 0,
                'ram_used_mb' => $parsedSystem['ram_used_mb'] ?? 0,
                'disk_total_gb' => $parsedSystem['disk_total_gb'] ?? 0,
                'disk_used_gb' => $parsedSystem['disk_used_gb'] ?? 0,
                'load_average' => $parsedSystem['load_average'] ?? 'N/A',
                'uptime' => $parsedSystem['uptime'] ?? 'N/A',
                'web_server_type' => $webServerType,
                'performance_score' => $scores['performance'],
                'security_score' => $scores['security'],
            ]);

            // Read & analyze logs
            $logResult = $this->logAnalyzer->analyzeLogs($server, $this->sshService);
            if ($logResult['unreadable'] !== []) {
                $scan->update(['incomplete_checks' => array_merge($incompleteChecks, $logResult['unreadable'])]);
            }

            // Generate Recommendations based on scan & logs
            $this->recommendationEngine->generate($server, $scan);

            return $scan;

        } catch (Exception $e) {
            $server->update([
                'status' => 'error',
                'last_error' => $e->getMessage(),
            ]);
            throw $e;
        } finally {
            $this->sshService->disconnect();
        }
    }

    /**
     * Map /etc/os-release to the family that decides package manager, paths and service names.
     *
     * @return 'debian'|'rhel'|'other'
     */
    public static function detectOsFamily(string $osRelease): string
    {
        $ids = '';
        if (preg_match('/^ID="?([^"\n]+)"?/m', $osRelease, $m)) {
            $ids .= ' '.strtolower($m[1]);
        }
        if (preg_match('/^ID_LIKE="?([^"\n]+)"?/m', $osRelease, $m)) {
            $ids .= ' '.strtolower($m[1]);
        }

        return match (true) {
            (bool) preg_match('/\b(debian|ubuntu)\b/', $ids) => 'debian',
            (bool) preg_match('/\b(rhel|fedora|centos|rocky|almalinux|ol)\b/', $ids) => 'rhel',
            default => 'other',
        };
    }

    protected function parseSystem(array $raw): array
    {
        $osName = 'Linux';
        if (preg_match('/PRETTY_NAME="([^"]+)"/', $raw['os_release'] ?? '', $m)) {
            $osName = $m[1];
        }
        $osFamily = self::detectOsFamily($raw['os_release'] ?? '');

        $cpuModel = 'Unknown CPU';
        if (preg_match('/Model name:\s*(.+)/', $raw['cpu_info'] ?? '', $m)) {
            $cpuModel = trim($m[1]);
        }

        $cpuCores = (int) ($raw['nproc'] ?? 1) ?: 1;

        // Parse free -m
        $ramTotal = 0;
        $ramUsed = 0;
        $ramFree = 0;
        $swapTotal = 0;
        $swapUsed = 0;
        if (! empty($raw['free_m'])) {
            $lines = explode("\n", $raw['free_m']);
            foreach ($lines as $line) {
                if (stripos($line, 'Mem:') === 0 || stripos($line, 'Mem:') !== false) {
                    $parts = preg_split('/\s+/', trim($line));
                    $ramTotal = isset($parts[1]) ? (int) $parts[1] : 0;
                    $ramUsed = isset($parts[2]) ? (int) $parts[2] : 0;
                    $ramFree = isset($parts[3]) ? (int) $parts[3] : 0;
                }
                if (stripos($line, 'Swap:') === 0 || stripos($line, 'Swap:') !== false) {
                    $parts = preg_split('/\s+/', trim($line));
                    $swapTotal = isset($parts[1]) ? (int) $parts[1] : 0;
                    $swapUsed = isset($parts[2]) ? (int) $parts[2] : 0;
                }
            }
        }

        // Parse `df -kP /` (POSIX format, sizes in 1K blocks) and convert to GB
        $diskTotal = 0.0;
        $diskUsed = 0.0;
        $diskPercent = '0%';
        if (! empty($raw['df_k'])) {
            $lines = explode("\n", trim($raw['df_k']));
            if (count($lines) >= 2) {
                $cols = preg_split('/\s+/', trim($lines[1]));
                $diskTotal = round(((float) ($cols[1] ?? 0)) / 1048576, 2);
                $diskUsed = round(((float) ($cols[2] ?? 0)) / 1048576, 2);
                $diskPercent = $cols[4] ?? '0%';
            }
        }

        // Parse uptime & load average
        $uptime = 'N/A';
        $loadAvg = 'N/A';
        if (! empty($raw['uptime'])) {
            $uptimeStr = $raw['uptime'];
            if (preg_match('/up\s+(.+?),\s+\d+\s+user/i', $uptimeStr, $m)) {
                $uptime = $m[1];
            }
            if (preg_match('/load average:\s*(.+)$/i', $uptimeStr, $m)) {
                $loadAvg = trim($m[1]);
            }
        }

        return [
            'os_name' => $osName,
            'os_family' => $osFamily,
            'cpu_model' => $cpuModel,
            'cpu_cores' => $cpuCores,
            'ram_total_mb' => $ramTotal,
            'ram_used_mb' => $ramUsed,
            'ram_free_mb' => $ramFree,
            'swap_total_mb' => $swapTotal,
            'swap_used_mb' => $swapUsed,
            'disk_total_gb' => $diskTotal,
            'disk_used_gb' => $diskUsed,
            'disk_percent' => $diskPercent,
            'uptime' => $uptime,
            'load_average' => $loadAvg,
            'kernel' => $raw['uname'] ?? '',
        ];
    }

    protected function parseNginx(array $raw): array
    {
        $installed = ! empty($raw['nginx_v']) && stripos($raw['nginx_v'], 'nginx version:') !== false;
        $version = 'Not Installed';
        if ($installed && preg_match('/nginx version:\s*(.+)/i', $raw['nginx_v'], $m)) {
            $version = trim($m[1]);
        }

        $active = trim($raw['nginx_status'] ?? '') === 'active';

        $workerProcesses = 'unknown';
        if (preg_match('/worker_processes\s+([0-9a-z_]+);/i', $raw['nginx_workers'] ?? '', $m)) {
            $workerProcesses = $m[1];
        }

        $workerConnections = 512;
        if (preg_match('/worker_connections\s+(\d+);/i', $raw['nginx_connections'] ?? '', $m)) {
            $workerConnections = (int) $m[1];
        }

        $gzipEnabled = stripos($raw['nginx_gzip'] ?? '', 'gzip on;') !== false;

        $keepalive = '65';
        if (preg_match('/keepalive_timeout\s+(\d+)/i', $raw['nginx_keepalive'] ?? '', $m)) {
            $keepalive = $m[1];
        }

        $clientMaxBody = '1M';
        if (preg_match('/client_max_body_size\s+([0-9a-zA-Z]+);/i', $raw['nginx_client_max'] ?? '', $m)) {
            $clientMaxBody = $m[1];
        }

        $configTestOk = stripos($raw['nginx_test'] ?? '', 'syntax is ok') !== false;
        if ($installed && ! $configTestOk && SshService::isPermissionDenied($raw['nginx_test'] ?? '')) {
            $configTestOk = null; // could not be verified without root
        }

        return [
            'installed' => $installed,
            'version' => $version,
            'active' => $active,
            'worker_processes' => $workerProcesses,
            'worker_connections' => $workerConnections,
            'gzip_enabled' => $gzipEnabled,
            'keepalive_timeout' => $keepalive,
            'client_max_body_size' => $clientMaxBody,
            'config_test_ok' => $configTestOk,
            'has_fastcgi_buffers' => ! empty($raw['nginx_buffers']),
        ];
    }

    protected function parseApache(array $raw): array
    {
        $installed = ! empty($raw['apache_v']) && (stripos($raw['apache_v'], 'Server version: Apache') !== false);
        $version = 'Not Installed';
        if ($installed && preg_match('/Server version:\s*(.+)/i', $raw['apache_v'], $m)) {
            $version = trim($m[1]);
        }

        $active = trim($raw['apache_status'] ?? '') === 'active';

        $mpm = 'unknown';
        if (! empty($raw['apache_modules'])) {
            if (stripos($raw['apache_modules'], 'mpm_event') !== false) {
                $mpm = 'event';
            } elseif (stripos($raw['apache_modules'], 'mpm_worker') !== false) {
                $mpm = 'worker';
            } elseif (stripos($raw['apache_modules'], 'mpm_prefork') !== false) {
                $mpm = 'prefork';
            }
        }

        // An installed Apache always lists at least one loaded module; no list means it could not be read.
        $modulesUnreadable = $installed && (trim($raw['apache_modules'] ?? '') === '' || SshService::isPermissionDenied($raw['apache_modules'] ?? ''));

        $modDeflate = $modulesUnreadable ? null : stripos($raw['apache_modules'] ?? '', 'deflate_module') !== false;
        $modRewrite = $modulesUnreadable ? null : stripos($raw['apache_modules'] ?? '', 'rewrite_module') !== false;
        $modSecurity = $modulesUnreadable ? null : stripos($raw['apache_modules'] ?? '', 'security2_module') !== false;

        $keepAlive = stripos($raw['apache_conf'] ?? '', 'KeepAlive On') !== false;

        return [
            'installed' => $installed,
            'version' => $version,
            'active' => $active,
            'mpm_mode' => $mpm,
            'mod_deflate' => $modDeflate,
            'mod_rewrite' => $modRewrite,
            'mod_security' => $modSecurity,
            'keep_alive' => $keepAlive,
        ];
    }

    protected function parsePhp(array $raw): array
    {
        $installed = ! empty($raw['php_v']);
        $version = 'Not Installed';
        if ($installed && preg_match('/PHP\s+([0-9\.]+)/i', $raw['php_v'], $m)) {
            $version = $m[1];
        }

        $opcacheEnabled = stripos($raw['php_opcache'] ?? '', 'On') !== false || stripos($raw['php_opcache'] ?? '', '1') !== false;

        $memoryLimit = '128M';
        if (preg_match('/memory_limit\s*=>\s*([^=\s]+)/i', $raw['php_memory'] ?? '', $m)) {
            $memoryLimit = $m[1];
        }

        $maxExecTime = '30';
        if (preg_match('/max_execution_time\s*=>\s*([^=\s]+)/i', $raw['php_exec_time'] ?? '', $m)) {
            $maxExecTime = $m[1];
        }

        $uploadMax = '2M';
        if (preg_match('/upload_max_filesize\s*=>\s*([^=\s]+)/i', $raw['php_upload'] ?? '', $m)) {
            $uploadMax = $m[1];
        }

        $hasFpm = ! empty($raw['php_fpm_status']);

        return [
            'installed' => $installed,
            'version' => $version,
            'opcache_enabled' => $opcacheEnabled,
            'memory_limit' => $memoryLimit,
            'max_execution_time' => $maxExecTime,
            'upload_max_filesize' => $uploadMax,
            'fpm_active' => $hasFpm,
        ];
    }

    protected function parseSsh(array $raw, int $connectedPort = 22): array
    {
        if (SshService::isPermissionDenied($raw['sshd_config'] ?? '')) {
            // At least one sshd config file was unreadable, so any value found may be overridden.
            return [
                'port' => $connectedPort,
                'permit_root_login' => null,
                'password_authentication' => null,
                'pubkey_authentication' => null,
                'is_default_port' => ($connectedPort === 22),
            ];
        }

        $permitRoot = 'yes';
        if (preg_match('/PermitRootLogin\s+([a-zA-Z0-9\-_]+)/i', $raw['sshd_config'] ?? '', $m)) {
            $permitRoot = strtolower($m[1]);
        }

        $passwordAuth = 'yes';
        if (preg_match('/PasswordAuthentication\s+([a-zA-Z0-9\-_]+)/i', $raw['sshd_config'] ?? '', $m)) {
            $passwordAuth = strtolower($m[1]);
        }

        $port = 22;
        if (preg_match('/Port\s+(\d+)/i', $raw['sshd_config'] ?? '', $m)) {
            $port = (int) $m[1];
        }

        $pubkeyAuth = 'yes';
        if (preg_match('/PubkeyAuthentication\s+([a-zA-Z0-9\-_]+)/i', $raw['sshd_config'] ?? '', $m)) {
            $pubkeyAuth = strtolower($m[1]);
        }

        return [
            'port' => $port,
            'permit_root_login' => $permitRoot,
            'password_authentication' => $passwordAuth,
            'pubkey_authentication' => $pubkeyAuth,
            'is_default_port' => ($port === 22),
        ];
    }

    protected function parseSecurity(array $raw): array
    {
        $ufwActive = stripos($raw['ufw_status'] ?? '', 'Status: active') !== false;
        $firewalldActive = stripos($raw['firewalld_status'] ?? '', 'running') !== false;
        $firewallActive = $ufwActive || $firewalldActive;

        // UFW refuses to report its status to non-root users.
        $firewallUnknown = ! $firewallActive && SshService::isPermissionDenied($raw['ufw_status'] ?? '');
        if ($firewallUnknown) {
            $firewallActive = null;
        }

        $fail2banActive = trim($raw['fail2ban_status'] ?? '') === 'active';

        $pendingSecurity = (int) ($raw['security_updates'] ?? 0);

        return [
            'firewall_active' => $firewallActive,
            'firewall_type' => $ufwActive ? 'UFW' : ($firewalldActive ? 'firewalld' : ($firewallUnknown ? 'Unknown' : 'None')),
            'fail2ban_active' => $fail2banActive,
            'pending_security_updates' => $pendingSecurity,
            'open_ports_summary' => $raw['open_ports'] ?? '',
        ];
    }

    /**
     * Human-readable list of checks that could not be verified (null values from the parsers).
     *
     * @return array<int, string>
     */
    protected function collectIncompleteChecks(array $nginx, array $apache, array $ssh, array $security): array
    {
        $incomplete = [];

        if (array_key_exists('permit_root_login', $ssh) && $ssh['permit_root_login'] === null) {
            $incomplete[] = 'SSH configuration (sshd_config)';
        }
        if (array_key_exists('firewall_active', $security) && $security['firewall_active'] === null) {
            $incomplete[] = 'Firewall status (UFW)';
        }
        if (! empty($nginx['installed']) && $nginx['config_test_ok'] === null) {
            $incomplete[] = 'Nginx config test (nginx -t)';
        }
        if (! empty($apache['installed']) && $apache['mod_deflate'] === null) {
            $incomplete[] = 'Apache module list';
        }

        return $incomplete;
    }
}
