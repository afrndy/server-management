<?php

namespace App\Services;

use App\Models\RecommendationEvent;
use App\Models\Server;
use App\Models\ServerLog;
use App\Models\ServerRecommendation;
use App\Models\ServerScan;
use App\Services\ConfigAudit\ConfigAuditor;
use App\Services\ConfigAudit\Reference;
use App\Services\ConfigAudit\ScanFacts;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

class RecommendationEngineService
{
    public function __construct(protected ConfigAuditor $configAuditor) {}

    /**
     * Generate structured optimization recommendations and store them for the server.
     *
     * @return array<int, ServerRecommendation>
     */
    public function generate(Server $server, ServerScan $scan): array
    {
        return $this->syncRecommendations($server, $this->build($server, $scan));
    }

    /**
     * Compute the recommendations for a scan without storing anything.
     *
     * Log-driven recommendations come from the server's current log snapshot, not from the scan,
     * so they are left out when an older scan is evaluated ($includeLogs = false).
     *
     * @return array<int, array<string, string|null>>
     */
    public function build(Server $server, ServerScan $scan, bool $includeLogs = true): array
    {
        $recommendations = [];
        $sys = $scan->system_config ?? [];
        $nginx = $scan->nginx_config ?? [];
        $apache = $scan->apache_config ?? [];
        $php = $scan->php_config ?? [];
        $ssh = $scan->ssh_config ?? [];
        $sec = $scan->security_config ?? [];
        // Scans made before OS detection existed were all treated as Debian/Ubuntu.
        $isRhel = ($sys['os_family'] ?? 'debian') === 'rhel';
        $phpFpmRestart = $isRhel ? 'systemctl restart php-fpm' : 'systemctl restart php*-fpm';

        // 1. RAM & Swap Recommendations
        if (! empty($sys['ram_total_mb'])) {
            $ramTotal = $sys['ram_total_mb'];
            $ramUsed = $sys['ram_used_mb'] ?? 0;
            $swapTotal = $sys['swap_total_mb'] ?? 0;
            $ramUsagePct = ($ramUsed / $ramTotal) * 100;

            if ($swapTotal == 0 && $ramTotal <= 4096) {
                $recommendations[] = [
                    'category' => 'resource',
                    'severity' => 'critical',
                    'title' => 'Create Swap Memory (Currently 0 MB)',
                    'description' => 'The server has '.round($ramTotal / 1024, 1).' GB RAM without any Swap file. During traffic spikes, critical processes like MySQL or PHP-FPM can be abruptly terminated by the Linux OOM-Killer.',
                    'current_value' => 'Swap: 0 MB',
                    'recommended_value' => 'Swap: 2048 MB (2 GB)',
                    'impact' => 'Prevents database crashing and maintains server stability under sudden high memory load.',
                    'fix_command' => "fallocate -l 2G /swapfile && chmod 600 /swapfile && mkswap /swapfile && swapon /swapfile && echo '/swapfile none swap sw 0 0' >> /etc/fstab && sysctl vm.swappiness=10",
                    ...Reference::columns(Reference::internal('servers with 4 GB RAM or less get 2 GB swap as a buffer against the OOM killer')),
                ];
            }

            if ($ramUsagePct > 85) {
                $recommendations[] = [
                    'category' => 'resource',
                    'severity' => 'warning',
                    'title' => 'Extremely High RAM Usage ('.round($ramUsagePct).'%)',
                    'description' => 'RAM utilization exceeds the safe threshold of 85%. Inspect top memory consumers or consider scaling instance memory.',
                    'current_value' => "RAM used: {$ramUsed} MB of {$ramTotal} MB",
                    'recommended_value' => 'Average utilization below 75%',
                    'impact' => 'Eliminates disk thrashing bottlenecks and reduces application response latency.',
                    'fix_command' => 'ps aux --sort=-%mem | head -n 10',
                    ...Reference::columns(Reference::internal('RAM use above 85% leaves little room for traffic peaks')),
                ];
            }
        }

        $diskPercent = ServerScoringService::diskPercent($sys);
        if ($diskPercent !== null && $diskPercent > ServerScoringService::DISK_WARNING_PERCENT) {
            $isCritical = $diskPercent > ServerScoringService::DISK_CRITICAL_PERCENT;
            $recommendations[] = [
                'category' => 'resource',
                'severity' => $isCritical ? 'critical' : 'warning',
                'title' => "Free Up Disk Space on / ({$diskPercent}% Used)",
                'description' => 'The root filesystem is '.$diskPercent.'% full ('.($sys['disk_used_gb'] ?? '?').' of '.($sys['disk_total_gb'] ?? '?').' GB). When it fills up, databases stop writing, logs are lost and services fail to start.',
                'current_value' => "{$diskPercent}% used",
                'recommended_value' => 'Below '.ServerScoringService::DISK_WARNING_PERCENT.'% used',
                'impact' => 'Keeps the database, logs and uploads writable, so the server does not stop when the disk fills.',
                'fix_command' => "df -h /; du -xh / --max-depth=2 2>/dev/null | sort -rh | head -n 20; journalctl --disk-usage\n"
                    .'# Common cleanups, check first: journalctl --vacuum-size=200M; '.($isRhel ? 'dnf clean all' : 'apt-get clean').'; old backups and rotated logs in /var/log',
                ...Reference::columns(Reference::internal('warning above '.ServerScoringService::DISK_WARNING_PERCENT.'%, critical above '.ServerScoringService::DISK_CRITICAL_PERCENT.'% used')),
            ];
        }

        // 2. Web server & PHP configuration rules (one class per rule, see ConfigAuditor)
        $facts = new ScanFacts($sys, $nginx, $apache, $php, $scan->database_config ?? [], $scan->hardening_config ?? []);
        foreach ($this->configAuditor->run($facts) as $finding) {
            if ($finding->recommendation !== null) {
                $recommendations[] = $finding->recommendation;
            }
        }

        // 3. Security & Hardening Recommendations
        if (! empty($ssh['permit_root_login']) && $ssh['permit_root_login'] === 'yes') {
            $recommendations[] = [
                'category' => 'security',
                'severity' => 'critical',
                'title' => 'Disable Direct Root Login via SSH',
                'description' => 'Direct SSH login as the "root" user is allowed. "root" exists on every Linux server, so it is the account password-guessing bots try first.',
                'current_value' => 'PermitRootLogin yes',
                'recommended_value' => 'PermitRootLogin prohibit-password or no',
                'impact' => 'An attacker can no longer get full control of the server by guessing the root password.',
                'fix_command' => $facts->sshDropInCommand(['PermitRootLogin' => 'prohibit-password']),
                ...Reference::columns(Reference::cis('SSH root login is disabled')),
            ];
        }

        if (! empty($ssh['is_default_port'])) {
            $recommendations[] = [
                'category' => 'security',
                'severity' => 'warning',
                'title' => 'Change Default SSH Port (Port 22)',
                'description' => 'SSH is operating on default port 22, the port automated bots scan for SSH. A different port is not real protection (a port scan finds it), but it keeps most bot noise out of the logs.',
                'current_value' => 'Port 22',
                'recommended_value' => 'Port 2222 or custom port above 1024',
                'impact' => 'Fewer automated login attempts in the auth logs, so real attacks are easier to spot.',
                ...Reference::columns(Reference::internal('log noise reduction; not required by CIS, key-only login is the real protection')),
                'fix_command' => $isRhel
                    ? "# Ensure firewall AND SELinux permit the new port first!\n# firewall-cmd --permanent --add-port=2222/tcp && firewall-cmd --reload\n# semanage port -a -t ssh_port_t -p tcp 2222\n# sed -i 's/^[#[:space:]]*Port 22/Port 2222/' /etc/ssh/sshd_config && systemctl restart sshd"
                    : "# Ensure firewall permits the new port first!\n# ufw allow 2222/tcp\n# sed -i 's/^[#[:space:]]*Port 22/Port 2222/' /etc/ssh/sshd_config && systemctl restart ssh",
            ];
        }

        // null = firewall status unreadable without root; don't recommend on unknown data
        if (! array_key_exists('firewall_active', $sec) || $sec['firewall_active'] === false) {
            $recommendations[] = [
                'category' => 'security',
                'severity' => 'critical',
                'title' => 'Enable Firewall (UFW / Firewalld)',
                'description' => 'No active firewall was detected! All open ports on this server are directly exposed to the public internet.',
                'current_value' => 'Firewall Inactive',
                'recommended_value' => ($isRhel ? 'firewalld' : 'UFW').' Active (Allow only SSH, HTTP 80, HTTPS 443)',
                'impact' => 'Shields internal databases (3306, 5432, 6379) from unauthorized internet access.',
                'fix_command' => $isRhel
                    ? '(rpm -q firewalld >/dev/null 2>&1 || dnf install -y firewalld) && systemctl enable --now firewalld && firewall-cmd --permanent --add-port='.($ssh['port'] ?? 22).'/tcp && firewall-cmd --permanent --add-service=http --add-service=https && firewall-cmd --reload'
                    : 'ufw default deny incoming && ufw default allow outgoing && ufw allow '.($ssh['port'] ?? 22).'/tcp && ufw allow 80/tcp && ufw allow 443/tcp && ufw --force enable',
                ...Reference::columns(Reference::cis('a host-based firewall is installed and active')),
            ];
        }

        if (empty($sec['fail2ban_active'])) {
            $recommendations[] = [
                'category' => 'security',
                'severity' => 'warning',
                'title' => 'Install & Enable Fail2ban',
                'description' => 'Fail2ban service is inactive. The server lacks automatic IP banning against repeated failed authentication attempts.',
                'current_value' => 'Fail2ban Inactive',
                'recommended_value' => 'Fail2ban Active (Banning brute-force attackers)',
                'impact' => 'Automatically bans IP addresses that fail to log in repeatedly (by default 5 failures in 10 minutes).',
                // fail2ban lives in EPEL on the RHEL family.
                'fix_command' => $isRhel
                    ? 'dnf install -y epel-release && dnf install -y fail2ban && systemctl enable --now fail2ban'
                    : 'apt-get update && apt-get install -y fail2ban && systemctl enable --now fail2ban',
                ...Reference::columns(Reference::link('Fail2ban project documentation', 'https://github.com/fail2ban/fail2ban')),
            ];
        }

        // 4. Log-driven Recommendations
        $logs = $includeLogs ? ServerLog::where('server_id', $server->id)->get() : collect();
        foreach ($logs as $log) {
            if ($log->log_type === 'nginx_error' || $log->log_type === 'nginx_access') {
                $summary = $log->summary ?? [];
                if (! empty($summary['bad_gateway_errors']) && $summary['bad_gateway_errors'] > 0) {
                    $recommendations[] = [
                        'category' => 'log_issue',
                        'severity' => 'critical',
                        'title' => 'Log Alert: Repeated 502 Bad Gateway Detected ('.$summary['bad_gateway_errors'].'x)',
                        'description' => 'Web server logs recorded recurring 502 Bad Gateway incidents. Common cause: pm.max_children pool exhausted or PHP scripts dying before completion.',
                        'current_value' => $summary['bad_gateway_errors'].' 502 Incidents logged',
                        'recommended_value' => '0 502 Incidents (Optimize PHP-FPM pool)',
                        'impact' => 'Visitors stop getting 502 error pages.',
                        'fix_command' => "sed -i 's/^pm.max_children = .*/pm.max_children = 50/' ".($isRhel ? '/etc/php-fpm.d/www.conf' : '/etc/php/*/fpm/pool.d/www.conf')." 2>/dev/null && {$phpFpmRestart} 2>/dev/null",
                        ...Reference::columns(Reference::link('PHP manual: FPM configuration (pm.max_children)', Reference::PHP_FPM_URL)),
                    ];
                }
            }

            if ($log->log_type === 'auth') {
                $summary = $log->summary ?? [];
                if (! empty($summary['total_failed_logins']) && $summary['total_failed_logins'] > 15) {
                    $recommendations[] = [
                        'category' => 'log_issue',
                        'severity' => 'critical',
                        'title' => 'Log Alert: SSH Brute-Force Attack In Progress ('.$summary['total_failed_logins'].' Failed Logins)',
                        'description' => 'Recorded '.$summary['total_failed_logins'].' failed authentication attempts. Attackers are actively targeting root and common usernames.',
                        'current_value' => $summary['total_failed_logins'].' Failed Logins',
                        'recommended_value' => 'Enforce SSH Key Only (PasswordAuthentication no)',
                        'impact' => 'Password guessing stops working: only holders of an authorized SSH key can log in.',
                        'fix_command' => $facts->sshDropInCommand(['PasswordAuthentication' => 'no']),
                        ...Reference::columns(Reference::link('OpenSSH manual: sshd_config (PasswordAuthentication)', Reference::OPENSSH_URL)),
                    ];
                }
            }

            if ($log->log_type === 'syslog') {
                $summary = $log->summary ?? [];
                if (! empty($summary['oom_killer_incidents']) && $summary['oom_killer_incidents'] > 0) {
                    $recommendations[] = [
                        'category' => 'log_issue',
                        'severity' => 'critical',
                        'title' => 'Log Alert: Kernel OOM-Killer Terminated Server Processes!',
                        'description' => 'System logs show processes were forcefully killed by Linux Out of Memory killer ('.$summary['oom_killer_incidents'].'x). Allocate swap or upgrade RAM immediately.',
                        'current_value' => $summary['oom_killer_incidents'].' OOM Incident(s)',
                        'recommended_value' => '0 OOM Kills',
                        'impact' => 'Prevents database or web server crashes during traffic spikes.',
                        'fix_command' => "dmesg -T | grep -i 'killed process' | tail -n 10",
                        ...Reference::columns(Reference::internal('any OOM kill in the system log is reported')),
                    ];
                }
            }

            foreach ($log->parsed_issues ?? [] as $issue) {
                $rule = self::logIssueRule((string) ($issue['type'] ?? ''), $isRhel);
                if ($rule !== null) {
                    $recommendations[] = $this->logIssueRecommendation($issue, $rule);
                }
            }
        }

        return $recommendations;
    }

    /**
     * Recommendation for one issue found by the log analyzer.
     *
     * @param  array<string, mixed>  $issue
     * @param  array{title: string, recommended: string, impact: string, fix: string, reference?: array{title: string, url: string|null}}  $rule
     * @return array<string, string|null>
     */
    protected function logIssueRecommendation(array $issue, array $rule): array
    {
        $count = max(1, (int) ($issue['count'] ?? 1));
        $reference = $rule['reference'] ?? Reference::internal('incident found by the log analyzer; the fix depends on its cause');

        return [
            'category' => 'log_issue',
            'severity' => ($issue['level'] ?? 'warning') === 'critical' ? 'critical' : 'warning',
            'title' => "{$rule['title']} ({$count}x)",
            'description' => (string) ($issue['message'] ?? $rule['title']),
            'current_value' => "{$count} incident".($count === 1 ? '' : 's').' in the recent log lines',
            'recommended_value' => $rule['recommended'],
            'impact' => $rule['impact'],
            'fix_command' => $rule['fix'],
            ...Reference::columns($reference),
        ];
    }

    /**
     * What to recommend for each log issue type. Most fixes are inspection commands, because the
     * right change depends on the cause the operator finds in the log.
     *
     * Rules without a reference get the internal log-analyzer reference.
     *
     * @return array{title: string, recommended: string, impact: string, fix: string, reference?: array{title: string, url: string|null}}|null
     */
    public static function logIssueRule(string $type, bool $isRhel): ?array
    {
        $fpmPools = $isRhel ? '/etc/php-fpm.d/' : '/etc/php/*/fpm/pool.d/';
        $phpLogs = '/var/log/php*-fpm.log /var/log/php-fpm/*.log';
        $apacheErrors = '/var/log/apache2/*error*.log /var/log/httpd/*error*log';
        $authLogs = '/var/log/auth.log /var/log/secure';

        return match ($type) {
            'apache_max_workers' => [
                'title' => 'Log Alert: Apache Ran Out of Workers',
                'recommended' => 'MaxRequestWorkers sized to RAM, no worker exhaustion',
                'impact' => 'Stops visitors from waiting while every Apache worker is busy.',
                'fix' => "apachectl -V | grep -i mpm; grep -rn 'MaxRequestWorkers' /etc/apache2 /etc/httpd 2>/dev/null\n# Raise MaxRequestWorkers only if RAM allows; first find out why requests are slow.",
            ],
            'apache_segfault' => [
                'title' => 'Log Alert: Apache Processes Crashing',
                'recommended' => '0 crashes',
                'impact' => 'Avoids dropped requests and restarts of Apache children.',
                'fix' => "grep -h 'exit signal' {$apacheErrors} 2>/dev/null | tail -n 5; apachectl -M 2>/dev/null",
            ],
            'proxy_backend_down' => [
                'title' => 'Log Alert: Apache Cannot Reach Its Backend',
                'recommended' => 'Backend service running and listening',
                'impact' => 'Visitors get 502/503 errors while the backend is down.',
                'fix' => 'systemctl --failed --no-pager; ss -tlnp | head -n 25',
            ],
            'php_fatal_errors' => [
                'title' => 'Log Alert: PHP Fatal Errors',
                'recommended' => '0 fatal errors',
                'impact' => 'Fixes pages that crash for visitors.',
                'fix' => "grep -h 'PHP Fatal error' {$phpLogs} {$apacheErrors} 2>/dev/null | tail -n 10",
            ],
            'php_fpm_max_children' => [
                'title' => 'Log Alert: PHP-FPM Out of Workers',
                'recommended' => 'pm.max_children sized to RAM (see the PHP-FPM pool sizing recommendation)',
                'impact' => 'Removes 502/504 errors caused by a full PHP worker pool.',
                'fix' => "grep -rn '^pm.max_children' {$fpmPools} 2>/dev/null\n# Size it from free RAM divided by the average worker memory, then restart PHP-FPM.",
                'reference' => Reference::link('PHP manual: FPM configuration (pm.max_children)', Reference::PHP_FPM_URL),
            ],
            'php_fpm_crashes' => [
                'title' => 'Log Alert: PHP-FPM Workers Crashing',
                'recommended' => '0 crashed workers',
                'impact' => 'Stops random failed requests when a worker dies.',
                'fix' => "grep -h 'exited on signal' {$phpLogs} 2>/dev/null | tail -n 10; php -m | head -n 60",
            ],
            'php_fpm_timeouts' => [
                'title' => 'Log Alert: PHP Scripts Timing Out',
                'recommended' => '0 timeouts (fix the slow queries or calls)',
                'impact' => 'Frees workers that slow scripts keep busy.',
                'fix' => "grep -h -E 'timed out|terminated by timeout' {$phpLogs} 2>/dev/null | tail -n 10",
            ],
            'mysql_too_many_connections' => [
                'title' => 'Log Alert: Database Connection Limit Reached',
                'recommended' => 'max_connections above peak use, or fewer idle connections',
                'impact' => 'Stops connection errors during traffic peaks.',
                'fix' => "mysql -e \"SHOW VARIABLES LIKE 'max_connections'; SHOW STATUS LIKE 'Max_used_connections'; SHOW FULL PROCESSLIST;\"",
            ],
            'mysql_crash' => [
                'title' => 'Log Alert: Database Crashed or Restarted',
                'recommended' => 'No unclean shutdowns',
                'impact' => 'Prevents data loss and downtime from repeated crashes.',
                'fix' => "tail -n 80 /var/log/mysql/error.log /var/log/mariadb/mariadb.log 2>/dev/null; dmesg -T | grep -i -E 'oom|mysql|mariadb' | tail -n 10",
            ],
            'postgresql_too_many_clients' => [
                'title' => 'Log Alert: PostgreSQL Connection Limit Reached',
                'recommended' => 'A connection pooler (PgBouncer) or fewer idle connections',
                'impact' => 'Stops connection errors during traffic peaks.',
                'fix' => "runuser -u postgres -- psql -c 'SHOW max_connections;' -c 'SELECT state, count(*) FROM pg_stat_activity GROUP BY state;'",
            ],
            'postgresql_panic' => [
                'title' => 'Log Alert: PostgreSQL Aborted (PANIC)',
                'recommended' => 'No PANIC entries',
                'impact' => 'Prevents downtime and possible data loss.',
                'fix' => 'tail -n 100 /var/log/postgresql/postgresql-*.log /var/lib/pgsql/data/log/*.log 2>/dev/null',
            ],
            'db_out_of_memory' => [
                'title' => 'Log Alert: Database Ran Out of Memory',
                'recommended' => 'Buffers sized to leave free RAM, swap present',
                'impact' => 'Stops failed queries and killed database processes.',
                'fix' => "free -m; dmesg -T | grep -i 'out of memory' | tail -n 10",
            ],
            'db_disk_full' => [
                'title' => 'Log Alert: Database Disk Is Full',
                'recommended' => 'Free disk space above 20%',
                'impact' => 'Writes fail and the database can stop until space is freed.',
                'fix' => 'df -h; du -xh /var --max-depth=2 2>/dev/null | sort -rh | head -n 15',
            ],
            'db_auth_failures' => [
                'title' => 'Log Alert: Many Failed Database Logins',
                'recommended' => 'Database reachable only from trusted addresses',
                'impact' => 'Blocks password guessing against the database.',
                'fix' => "ss -tn state established '( sport = :3306 or sport = :5432 )' | head -n 25",
            ],
            'redis_misconf' => [
                'title' => 'Log Alert: Redis Cannot Save to Disk',
                'recommended' => 'Writable data directory with free space',
                'impact' => 'Redis refuses all writes while saving fails.',
                'fix' => "grep -E '^dir ' /etc/redis/redis.conf /etc/redis.conf 2>/dev/null; df -h",
            ],
            'redis_oom' => [
                'title' => 'Log Alert: Redis Memory Limit Reached',
                'recommended' => 'Higher maxmemory or an eviction policy such as allkeys-lru for caches',
                'impact' => 'Applications stop failing on Redis writes.',
                'fix' => "grep -E '^(maxmemory|maxmemory-policy)' /etc/redis/redis.conf /etc/redis.conf 2>/dev/null",
            ],
            'redis_fork_failed' => [
                'title' => 'Log Alert: Redis Background Save Can Fail',
                'recommended' => 'vm.overcommit_memory = 1',
                'impact' => 'Lets Redis save its data under memory pressure.',
                'fix' => "sysctl vm.overcommit_memory=1 && echo 'vm.overcommit_memory = 1' > /etc/sysctl.d/99-redis.conf",
                'reference' => Reference::link('Redis docs: administration (vm.overcommit_memory)', 'https://redis.io/docs/latest/operate/oss_and_stack/management/admin/'),
            ],
            'redis_attack' => [
                'title' => 'Log Alert: Redis Is Being Attacked',
                'recommended' => 'Redis bound to 127.0.0.1 with a password',
                'impact' => 'Closes the port attackers are probing.',
                'fix' => 'ss -tlnp | grep 6379',
            ],
            'root_password_login' => [
                'title' => 'Log Alert: Root Logged In With a Password',
                'recommended' => 'PermitRootLogin no (or prohibit-password) and key-only login',
                'impact' => 'Removes the easiest way to take over the server.',
                'fix' => "grep -h 'Accepted password for root' {$authLogs} 2>/dev/null | tail -n 5",
            ],
            'login_after_failures' => [
                'title' => 'Log Alert: Login Succeeded After Many Failures',
                'recommended' => 'Verify the account, change its password, review its activity',
                'impact' => 'Catches a guessed password before it is used further.',
                'fix' => "last -i -n 20; grep -h 'Accepted' {$authLogs} 2>/dev/null | tail -n 10",
            ],
            'sudo_failures' => [
                'title' => 'Log Alert: Repeated Failed sudo Attempts',
                'recommended' => 'No failed sudo authentications',
                'impact' => 'Shows an account trying to reach root.',
                'fix' => "grep -h 'sudo:' {$authLogs} 2>/dev/null | grep -iE 'authentication failure|incorrect password' | tail -n 10",
            ],
            'web_login_flood' => [
                'title' => 'Log Alert: Password Guessing Against Web Logins',
                'recommended' => 'Rate limiting or Fail2ban on login pages, xmlrpc.php blocked',
                'impact' => 'Stops bots from guessing application passwords.',
                'fix' => "grep -h -E 'POST /(wp-login|xmlrpc)' /var/log/nginx/*access*.log /var/log/apache2/*access*.log /var/log/httpd/*access*log 2>/dev/null | awk '{print \$1}' | sort | uniq -c | sort -rn | head -n 10",
            ],
            'filesystem_readonly' => [
                'title' => 'Log Alert: Filesystem Went Read-Only',
                'recommended' => 'Healthy disk, filesystem mounted read-write',
                'impact' => 'The server cannot write data until fixed: back up and check the disk now.',
                'fix' => "dmesg -T | grep -i -E 'read-only|I/O error|EXT4-fs error|XFS' | tail -n 20; mount | grep ' ro,'",
            ],
            'kernel_hung_task' => [
                'title' => 'Log Alert: Kernel Reports Blocked Tasks',
                'recommended' => 'No tasks blocked longer than two minutes',
                'impact' => 'Finds failing disks and stuck mounts before they freeze the server.',
                'fix' => "dmesg -T | grep -i 'blocked for more than' | tail -n 10; vmstat 1 3",
            ],
            'app_segfault' => [
                'title' => 'Log Alert: Programs Crashing With Segfault',
                'recommended' => '0 segfaults',
                'impact' => 'Finds a broken extension, package or RAM fault.',
                'fix' => "dmesg -T | grep -i 'segfault' | tail -n 10",
            ],
            'service_failures' => [
                'title' => 'Log Alert: Services Failed',
                'recommended' => 'No failed systemd units',
                'impact' => 'Brings back services that stopped working.',
                'fix' => 'systemctl --failed --no-pager',
            ],
            default => null,
        };
    }

    /**
     * Stable identity of a rule across scans. Titles carry live numbers
     * ("RAM Usage (87%)"), so parenthesised details are ignored.
     */
    public static function ruleKey(string $category, string $title): string
    {
        return $category.':'.Str::slug(preg_replace('/\([^)]*\)/', '', $title));
    }

    /**
     * A finding this scan still detects goes back to open when it was marked fixed (the fix did not work)
     * or when its accepted exception reached the review date.
     *
     * Log alerts stay fixed: they keep firing while the incident is in the recent log lines, even after the cause is gone.
     */
    protected function reopenIfNeeded(ServerRecommendation $recommendation): void
    {
        $event = match (true) {
            $recommendation->status === ServerRecommendation::Fixed && $recommendation->category !== 'log_issue' => RecommendationEvent::Redetected,
            $recommendation->isExceptionDue() => RecommendationEvent::ExceptionExpired,
            default => null,
        };

        if ($event === null) {
            return;
        }

        $recommendation->update(['status' => ServerRecommendation::Open, 'exception_reason' => null, 'review_at' => null]);
        RecommendationEvent::record($recommendation, $event);
    }

    /**
     * Update findings in place instead of recreating them, so a fixed or accepted mark
     * survives rescans (see reopenIfNeeded). Findings no longer detected are removed.
     *
     * @param  array<int, array<string, mixed>>  $recommendations
     * @return array<int, ServerRecommendation>
     */
    protected function syncRecommendations(Server $server, array $recommendations): array
    {
        return DB::transaction(function () use ($server, $recommendations): array {
            $existing = ServerRecommendation::where('server_id', $server->id)->get()->keyBy('rule_key');
            $saved = [];
            $seen = [];

            foreach ($recommendations as $rec) {
                $key = self::ruleKey($rec['category'], $rec['title']);

                // The same rule can fire from two sources (e.g. Nginx error + access log); keep one.
                if (isset($seen[$key])) {
                    continue;
                }
                $seen[$key] = true;

                // These columns are VARCHAR(255); vhost lists can make them longer.
                foreach (['title', 'current_value', 'recommended_value'] as $column) {
                    if (isset($rec[$column])) {
                        $rec[$column] = Str::limit($rec[$column], 250);
                    }
                }

                $attributes = $rec + ['server_id' => $server->id, 'rule_key' => $key];

                if ($current = $existing->pull($key)) {
                    $current->update($attributes);
                    $this->reopenIfNeeded($current);
                    $saved[] = $current;
                } else {
                    $saved[] = ServerRecommendation::create($attributes);
                }
            }

            // Whatever was not saved now was not detected in this scan: the issue is gone. This also removes
            // older duplicates sharing a rule_key, which keyBy() above never sees.
            $stale = ServerRecommendation::where('server_id', $server->id)
                ->whereNotIn('id', array_map(fn (ServerRecommendation $rec): int => $rec->id, $saved))
                ->get();

            // History: one entry per finding that disappeared (duplicates of a still-detected rule are only cleanup).
            $stale->reject(fn (ServerRecommendation $rec): bool => $rec->rule_key !== null && isset($seen[$rec->rule_key]))
                ->unique(fn (ServerRecommendation $rec): string => $rec->rule_key ?? 'id:'.$rec->id)
                ->each(fn (ServerRecommendation $rec) => RecommendationEvent::record($rec, RecommendationEvent::NoLongerDetected));

            ServerRecommendation::whereKey($stale->modelKeys())->delete();

            return $saved;
        });
    }
}
