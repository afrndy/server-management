<?php

namespace App\Services;

use App\Models\Server;
use App\Models\ServerLog;
use App\Models\ServerRecommendation;
use App\Models\ServerScan;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

class RecommendationEngineService
{
    /**
     * Generate structured optimization recommendations.
     */
    public function generate(Server $server, ServerScan $scan): array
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
        $phpIni = $isRhel ? '/etc/php.ini' : '/etc/php/*/fpm/php.ini /etc/php/*/cli/php.ini';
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
                ];
            }
        }

        // 2. Nginx Optimizations
        if (! empty($nginx['installed'])) {
            // Gzip compression
            if (empty($nginx['gzip_enabled'])) {
                $recommendations[] = [
                    'category' => 'nginx',
                    'severity' => 'critical',
                    'title' => 'Enable Gzip Compression in Nginx',
                    'description' => 'Gzip compression is currently disabled in Nginx HTTP configuration. CSS, JS, and HTML assets are being served uncompressed.',
                    'current_value' => 'gzip off;',
                    'recommended_value' => 'gzip on; gzip_comp_level 5; gzip_types text/plain text/css application/json application/javascript;',
                    'impact' => 'Saves up to 70% bandwidth and accelerates page loading speeds 2-3x.',
                    'fix_command' => "sed -i 's/# gzip on;/gzip on; gzip_disable \"msie6\"; gzip_vary on; gzip_proxied any; gzip_comp_level 6; gzip_buffers 16 8k; gzip_http_version 1.1; gzip_types text\/plain text\/css application\/json application\/javascript text\/xml application\/xml application\/xml+rss text\/javascript;/' /etc/nginx/nginx.conf && nginx -t && systemctl reload nginx",
                ];
            }

            // Worker Connections
            $workerConn = (int) ($nginx['worker_connections'] ?? 512);
            if ($workerConn < 1024) {
                $recommendations[] = [
                    'category' => 'nginx',
                    'severity' => 'warning',
                    'title' => 'Increase Nginx worker_connections',
                    'description' => "Current worker_connections is set to {$workerConn}. This restricts the number of simultaneous concurrent connections Nginx can handle.",
                    'current_value' => "worker_connections {$workerConn};",
                    'recommended_value' => 'worker_connections 2048;',
                    'impact' => 'Prevents "worker_connections are not enough" errors and enables serving thousands of concurrent users.',
                    'fix_command' => "sed -i 's/worker_connections [0-9]*/worker_connections 2048/' /etc/nginx/nginx.conf && nginx -t && systemctl reload nginx",
                ];
            }

            // Worker processes auto
            if (($nginx['worker_processes'] ?? '') !== 'auto') {
                $recommendations[] = [
                    'category' => 'nginx',
                    'severity' => 'info',
                    'title' => 'Set worker_processes to "auto"',
                    'description' => 'A static worker_processes configuration does not utilize all available CPU cores.',
                    'current_value' => "worker_processes {$nginx['worker_processes']};",
                    'recommended_value' => 'worker_processes auto;',
                    'impact' => 'Nginx automatically scales workers across all available CPU cores for maximum multi-core throughput.',
                    'fix_command' => "sed -i 's/worker_processes [0-9]*/worker_processes auto/' /etc/nginx/nginx.conf && nginx -t && systemctl reload nginx",
                ];
            }

            // FastCGI Buffering
            if (empty($nginx['has_fastcgi_buffers'])) {
                $recommendations[] = [
                    'category' => 'nginx',
                    'severity' => 'warning',
                    'title' => 'Optimize FastCGI Buffers for PHP',
                    'description' => 'Default FastCGI buffers are too small for modern dynamic PHP applications, forcing Nginx to write response buffers to slow disk I/O.',
                    'current_value' => 'Default FastCGI buffers (4k/8k)',
                    'recommended_value' => 'fastcgi_buffer_size 128k; fastcgi_buffers 4 256k; fastcgi_busy_buffers_size 256k;',
                    'impact' => 'Eliminates disk I/O bottlenecks and accelerates PHP to Nginx throughput.',
                    'fix_command' => "echo -e 'fastcgi_buffer_size 128k;\nfastcgi_buffers 4 256k;\nfastcgi_busy_buffers_size 256k;' > /etc/nginx/conf.d/fastcgi_buffers.conf && nginx -t && systemctl reload nginx",
                ];
            }
        }

        // 3. Apache Optimizations
        if (! empty($apache['installed'])) {
            if (($apache['mpm_mode'] ?? '') === 'prefork') {
                $recommendations[] = [
                    'category' => 'apache',
                    'severity' => 'critical',
                    'title' => 'Migrate Apache MPM from Prefork to Event',
                    'description' => 'Apache is operating with MPM Prefork. This mode allocates an entire dedicated process per connection, heavily consuming RAM.',
                    'current_value' => 'mpm_prefork',
                    'recommended_value' => 'mpm_event + PHP-FPM',
                    'impact' => 'Reduces memory usage by up to 60% and handles 5x more concurrent requests.',
                    'fix_command' => $isRhel
                        ? "sed -i -e 's/^LoadModule mpm_prefork_module/#LoadModule mpm_prefork_module/' -e 's/^#\\s*LoadModule mpm_event_module/LoadModule mpm_event_module/' /etc/httpd/conf.modules.d/00-mpm.conf && httpd -t && systemctl restart httpd"
                        : 'a2dismod mpm_prefork && a2enmod mpm_event proxy_fcgi setenvif && systemctl restart apache2',
                ];
            }

            // null = module list unreadable without root; don't recommend on unknown data
            if (! array_key_exists('mod_deflate', $apache) || $apache['mod_deflate'] === false) {
                $recommendations[] = [
                    'category' => 'apache',
                    'severity' => 'critical',
                    'title' => 'Enable Apache mod_deflate (Gzip Compression)',
                    'description' => 'The mod_deflate compression module in Apache is disabled.',
                    'current_value' => 'mod_deflate Disabled',
                    'recommended_value' => 'mod_deflate Enabled',
                    'impact' => 'Reduces HTML, CSS, and JS transfer sizes by up to 70%.',
                    'fix_command' => $isRhel
                        ? "sed -i 's/^#\\s*LoadModule deflate_module/LoadModule deflate_module/' /etc/httpd/conf.modules.d/00-base.conf && httpd -t && systemctl restart httpd"
                        : 'a2enmod deflate && systemctl restart apache2',
                ];
            }
        }

        // 4. PHP Optimizations
        if (! empty($php['installed'])) {
            if (empty($php['opcache_enabled'])) {
                $recommendations[] = [
                    'category' => 'php',
                    'severity' => 'critical',
                    'title' => 'Enable PHP Zend OPcache',
                    'description' => 'Zend OPcache is DISABLED! Every single HTTP request forces PHP to recompile scripts from disk, causing massive latency.',
                    'current_value' => 'opcache.enable = 0 / Off',
                    'recommended_value' => 'opcache.enable = 1, opcache.memory_consumption = 128',
                    'impact' => 'Improves application response speed by up to 300% (3x faster) and drastically cuts CPU load.',
                    'fix_command' => $isRhel
                        ? "(rpm -q php-opcache >/dev/null 2>&1 || dnf install -y php-opcache) && sed -i 's/^;\\?opcache.enable=.*/opcache.enable=1/' /etc/php.d/10-opcache.ini && {$phpFpmRestart}"
                        : "sed -i 's/;opcache.enable=1/opcache.enable=1/' {$phpIni} 2>/dev/null; sed -i 's/opcache.enable=0/opcache.enable=1/' {$phpIni} 2>/dev/null; {$phpFpmRestart} 2>/dev/null",
                ];
            }

            $memLimit = strtoupper($php['memory_limit'] ?? '128M');
            if ($memLimit === '128M' || $memLimit === '64M') {
                $recommendations[] = [
                    'category' => 'php',
                    'severity' => 'warning',
                    'title' => 'Increase PHP memory_limit to 256M or 512M',
                    'description' => "Current PHP memory_limit is {$memLimit}. For modern frameworks like Laravel, this limit frequently causes 'Allowed memory size exhausted' errors.",
                    'current_value' => "memory_limit = {$memLimit}",
                    'recommended_value' => 'memory_limit = 256M',
                    'impact' => 'Prevents crashes during batch processing, image uploads, and heavy queries.',
                    'fix_command' => "sed -i 's/^memory_limit = .*/memory_limit = 256M/' {$phpIni} 2>/dev/null && {$phpFpmRestart} 2>/dev/null",
                ];
            }
        }

        // 5. Security & Hardening Recommendations
        if (! empty($ssh['permit_root_login']) && $ssh['permit_root_login'] === 'yes') {
            $recommendations[] = [
                'category' => 'security',
                'severity' => 'critical',
                'title' => 'Disable Direct Root Login via SSH',
                'description' => 'Direct SSH login as the "root" user is allowed. This is the primary target for automated brute-force attacks globally.',
                'current_value' => 'PermitRootLogin yes',
                'recommended_value' => 'PermitRootLogin prohibit-password or no',
                'impact' => 'Closes the biggest vulnerability for unauthorized root takeovers.',
                'fix_command' => "sed -i 's/^[#[:space:]]*PermitRootLogin.*/PermitRootLogin prohibit-password/' /etc/ssh/sshd_config && systemctl restart sshd || systemctl restart ssh",
            ];
        }

        if (! empty($ssh['is_default_port'])) {
            $recommendations[] = [
                'category' => 'security',
                'severity' => 'warning',
                'title' => 'Change Default SSH Port (Port 22)',
                'description' => 'SSH is operating on default port 22. Over 95% of automated bot scans target port 22.',
                'current_value' => 'Port 22',
                'recommended_value' => 'Port 2222 or custom port above 1024',
                'impact' => 'Cuts 90%+ of automated brute-force attack noise in auth logs.',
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
                'impact' => 'Automatically bans malicious IPs for hours after 3-5 failed login attempts.',
                // fail2ban lives in EPEL on the RHEL family.
                'fix_command' => $isRhel
                    ? 'dnf install -y epel-release && dnf install -y fail2ban && systemctl enable --now fail2ban'
                    : 'apt-get update && apt-get install -y fail2ban && systemctl enable --now fail2ban',
            ];
        }

        // 6. Log-driven Recommendations
        $logs = ServerLog::where('server_id', $server->id)->get();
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
                        'impact' => 'Eliminates visitor checkout failures and reduces bounce rates.',
                        'fix_command' => "sed -i 's/^pm.max_children = .*/pm.max_children = 50/' ".($isRhel ? '/etc/php-fpm.d/www.conf' : '/etc/php/*/fpm/pool.d/www.conf')." 2>/dev/null && {$phpFpmRestart} 2>/dev/null",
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
                        'impact' => 'Renders server completely immune to dictionary and password guessing attacks.',
                        'fix_command' => "sed -i 's/^[#[:space:]]*PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config && systemctl reload sshd || systemctl reload ssh",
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
                    ];
                }
            }
        }

        return $this->syncRecommendations($server, $recommendations);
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
     * Update findings in place instead of recreating them, so a "resolved" mark
     * survives rescans. Findings no longer detected are removed.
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

                $attributes = $rec + ['server_id' => $server->id, 'rule_key' => $key];

                if ($current = $existing->pull($key)) {
                    $current->update($attributes);
                    $saved[] = $current;
                } else {
                    $saved[] = ServerRecommendation::create($attributes + ['is_resolved' => false]);
                }
            }

            // Whatever is left was not detected in this scan: the issue is gone.
            if ($existing->isNotEmpty()) {
                ServerRecommendation::whereKey($existing->pluck('id')->filter()->all())->delete();
            }
            ServerRecommendation::where('server_id', $server->id)->whereNull('rule_key')->delete();

            return $saved;
        });
    }
}
