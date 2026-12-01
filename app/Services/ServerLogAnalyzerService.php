<?php

namespace App\Services;

use App\Models\Server;
use App\Models\ServerLog;
use Illuminate\Support\Facades\DB;

class ServerLogAnalyzerService
{
    /**
     * Log types whose raw lines are not stored: logged SQL statements can contain passwords.
     *
     * @var array<int, string>
     */
    public const NO_RAW_TAIL = self::DATABASE_LOG_TYPES;

    /**
     * Logs that are only read when database scanning is on (monitoring.scan_databases).
     *
     * @var array<int, string>
     */
    public const DATABASE_LOG_TYPES = ['mysql', 'postgresql', 'redis'];

    public const NO_RAW_TAIL_NOTE = '(Raw lines of database logs are not stored, because logged SQL statements can contain passwords. The findings above are based on the full log.)';

    /**
     * Read and analyze remote logs via SSH (as root when available).
     *
     * Logs that exist but cannot be read are reported as unreadable instead of
     * being stored as an empty (and misleadingly "clean") log.
     *
     * Nothing is saved here: the caller stores the entries with replaceServerLogs() together
     * with the rest of the scan, so a cancelled or failed scan leaves the previous logs intact.
     *
     * @return array{entries: array<int, array{log_type: string, file_path: string, summary: array, raw_tail: string, parsed_issues: array}>, unreadable: array<int, string>}
     */
    public function analyzeLogs(Server $server, SshService $ssh): array
    {
        $sources = config('monitoring.scan_databases')
            ? $this->sources()
            : array_filter($this->sources(), fn (array $source): bool => ! in_array($source['log_type'], self::DATABASE_LOG_TYPES, true));

        $logEntries = [];
        $unreadable = [];

        foreach ($sources as $source) {
            $output = $ssh->executePrivileged($source['command']);

            if ($output === '' || $output === 'not_found') {
                continue;
            }

            if ($this->isUnreadableLogOutput($output)) {
                $unreadable[] = $source['label'];

                continue;
            }

            $parsed = $source['parser']($output);
            $logEntries[] = [
                'log_type' => $source['log_type'],
                'file_path' => $source['file_path'],
                'summary' => $parsed['summary'],
                // Database logs can hold passwords from logged SQL statements, so their raw lines are never stored.
                'raw_tail' => in_array($source['log_type'], self::NO_RAW_TAIL, true)
                    ? self::NO_RAW_TAIL_NOTE
                    : $this->redactSecrets($output),
                'parsed_issues' => $parsed['issues'],
            ];
        }

        return [
            'entries' => $logEntries,
            'unreadable' => $unreadable,
        ];
    }

    /**
     * Every log that is read: where it lives, how to read it and which parser understands it.
     *
     * Sites often log to their own files, so web server logs are read from every matching file
     * (the newest lines of up to ten of them), not only from the default access.log / error.log.
     *
     * @return array<int, array{log_type: string, label: string, file_path: string, command: string, parser: \Closure}>
     */
    protected function sources(): array
    {
        return [
            [
                'log_type' => 'nginx_access',
                'label' => 'Nginx access log',
                'file_path' => '/var/log/nginx/*access*.log',
                'command' => self::tailFiles('ls /var/log/nginx/*access*.log', 120),
                'parser' => fn (string $text): array => $this->parseWebAccessLog($text, 'nginx_access'),
            ],
            [
                'log_type' => 'nginx_error',
                'label' => 'Nginx error log',
                'file_path' => '/var/log/nginx/*error*.log',
                'command' => self::tailFiles('ls /var/log/nginx/*error*.log', 120),
                'parser' => fn (string $text): array => $this->parseNginxErrorLog($text),
            ],
            [
                'log_type' => 'apache_access',
                'label' => 'Apache access log',
                'file_path' => '/var/log/apache2/*access*.log, /var/log/httpd/*access*log',
                'command' => self::tailFiles('ls /var/log/apache2/*access*.log /var/log/httpd/*access*log', 120),
                'parser' => fn (string $text): array => $this->parseWebAccessLog($text, 'apache_access'),
            ],
            [
                'log_type' => 'apache_error',
                'label' => 'Apache error log',
                'file_path' => '/var/log/apache2/*error*.log, /var/log/httpd/*error*log',
                'command' => self::tailFiles('ls /var/log/apache2/*error*.log /var/log/httpd/*error*log', 120),
                'parser' => fn (string $text): array => $this->parseApacheErrorLog($text),
            ],
            [
                'log_type' => 'php_fpm',
                'label' => 'PHP-FPM log',
                'file_path' => '/var/log/php*-fpm.log, /var/log/php-fpm/*.log',
                'command' => self::tailFiles('ls /var/log/php*-fpm.log /var/log/php-fpm/*.log', 150, 5),
                'parser' => fn (string $text): array => $this->parsePhpFpmLog($text),
            ],
            [
                'log_type' => 'mysql',
                'label' => 'MySQL / MariaDB error log',
                'file_path' => '/var/log/mysql/error.log, /var/log/mariadb/mariadb.log, /var/log/mysqld.log',
                'command' => self::tailFiles('ls /var/log/mysql/error.log /var/log/mariadb/mariadb.log /var/log/mysqld.log', 200, 1),
                'parser' => fn (string $text): array => $this->parseMysqlLog($text),
            ],
            [
                'log_type' => 'postgresql',
                'label' => 'PostgreSQL log',
                'file_path' => '/var/log/postgresql/postgresql-*.log, /var/lib/pgsql/data/log/*.log',
                'command' => self::tailFiles('ls -t /var/log/postgresql/postgresql-*.log /var/lib/pgsql/data/log/*.log /var/lib/pgsql/*/data/log/*.log', 200, 1),
                'parser' => fn (string $text): array => $this->parsePostgresqlLog($text),
            ],
            [
                'log_type' => 'redis',
                'label' => 'Redis log',
                'file_path' => '/var/log/redis/redis-server.log, /var/log/redis/redis.log',
                'command' => self::tailFiles('ls /var/log/redis/redis-server.log /var/log/redis/redis.log', 200, 1),
                'parser' => fn (string $text): array => $this->parseRedisLog($text),
            ],
            [
                'log_type' => 'fail2ban',
                'label' => 'Fail2ban log',
                'file_path' => '/var/log/fail2ban.log',
                'command' => self::tailFiles('ls /var/log/fail2ban.log', 400, 1),
                'parser' => fn (string $text): array => $this->parseFail2banLog($text),
            ],
            [
                'log_type' => 'auth',
                'label' => 'SSH auth log (auth.log / secure)',
                'file_path' => '/var/log/auth.log, /var/log/secure',
                'command' => '(test -f /var/log/auth.log && tail -n 400 /var/log/auth.log 2>&1) || (test -f /var/log/secure && tail -n 400 /var/log/secure 2>&1) || echo "not_found"',
                'parser' => fn (string $text): array => $this->parseAuthLog($text),
            ],
            [
                'log_type' => 'syslog',
                'label' => 'System / kernel log (journal / syslog)',
                'file_path' => 'journalctl, /var/log/syslog',
                'command' => '(which journalctl >/dev/null 2>&1 && journalctl -n 150 -p err..emerg --no-pager 2>&1) || (test -f /var/log/syslog && tail -n 150 /var/log/syslog 2>&1) || echo "not_found"',
                'parser' => fn (string $text): array => $this->parseSyslog($text),
            ],
        ];
    }

    /**
     * Shell snippet that prints the last lines of every file a listing command finds, or "not_found".
     *
     * The scan runs as root, and some log folders are writable by a service account (postgres, redis, mysql).
     * So only regular files are read, names are read line by line (no word splitting or glob expansion of
     * file names), and each file is opened with `dd iflag=nofollow`: a symlink planted in the folder
     * (to /etc/shadow, for example) is refused at open time, with no check-then-read race.
     * Only the last 1 MB of a file is read. Errors stay in the output (2>&1) so unreadable files are detected.
     */
    protected static function tailFiles(string $listCommand, int $lines, int $maxFiles = 10): string
    {
        $listing = str_replace('ls ', 'ls -1d ', $listCommand);

        return "files=\$({$listing} 2>/dev/null | while IFS= read -r f; do if [ -f \"\$f\" ] && [ ! -L \"\$f\" ]; then printf '%s\\n' \"\$f\"; fi; done | head -n {$maxFiles}); "
            .'if [ -n "$files" ]; then printf \'%s\n\' "$files" | while IFS= read -r f; do '
            .'s=$(stat -c %s -- "$f" 2>/dev/null || echo 0); k=0; if [ "$s" -gt 1048576 ]; then k=$((s - 1048576)); fi; '
            ."dd if=\"\$f\" iflag=nofollow,skip_bytes skip=\"\$k\" bs=65536 status=none 2>&1 | tail -n {$lines}; "
            .'done; else echo "not_found"; fi';
    }

    /**
     * Mask passwords that services write into their logs (failed CREATE ROLE ... PASSWORD statements,
     * IDENTIFIED BY clauses, password=... in connection strings), so they are never stored or shown.
     */
    public function redactSecrets(string $text): string
    {
        $patterns = [
            // SQL statements: PASSWORD '...', IDENTIFIED [WITH plugin] BY '...'
            "/\\b(PASSWORD|IDENTIFIED\\s+(?:WITH\\s+\\S+\\s+)?BY)(\\s+)('[^']*'|\"[^\"]*\")/i" => '$1$2<redacted>',
            // sudo log lines: keep the program, drop its arguments (they often carry credentials)
            '/\\b(COMMAND=\\S+)[ \\t][^\\n]*/' => '$1 <arguments redacted>',
            // mysql -uroot -pS3cret, mysqldump ... -pS3cret
            '/\\b((?:mysql|mysqldump|mysqladmin|mariadb)\\S*\\b[^\\n]*?\\s-p)(?!\\s)\\S+/i' => '$1<redacted>',
            // --password S3cret / --password=S3cret
            '/(--password[= ]+)[^\\s;,&)]+/i' => '$1<redacted>',
            // curl -u user:pass
            '/(\\s-u\\s*[^\\s:]+:)\\S+/' => '$1<redacted>',
            // scheme://user:pass@host
            '/(:\\/\\/[^\\s:\\/@]+:)[^\\s@\\/]+@/' => '$1<redacted>@',
            // Authorization headers
            '/(Authorization:\\s*(?:Bearer|Basic|Token)\\s+)\\S+/i' => '$1<redacted>',
            // tokens in query strings and reset links
            '/([?&](?:token|api_key|apikey|access_token|refresh_token|key|secret|signature|sig|code|password|auth|session|sid)=)[^&\\s"\']+/i' => '$1<redacted>',
            '/(\\/(?:reset-password|password\\/reset|password-reset)\\/)[^\\s\\/?"\']+/i' => '$1<redacted>',
            // password=..., passwd: ..., requirepass ...
            '/\\b(password|passwd|pwd|requirepass)(\\s*[=:]\\s*)("[^"]*"|\'[^\']*\'|[^\\s;,&)]+)/i' => '$1$2<redacted>',
            // sshpass -p S3cret
            '/\\b(sshpass\\s+-p\\s*)("[^"]*"|\'[^\']*\'|\\S+)/' => '$1<redacted>',
            // echo S3cret | sudo -S ... (also printf)
            '/\\b((?:echo|printf)\\s+)("[^"]*"|\'[^\']*\'|\\S+)(\\s*\\|\\s*sudo\\b)/' => '$1<redacted>$3',
        ];

        return (string) preg_replace(array_keys($patterns), array_values($patterns), $text);
    }

    /**
     * Whether the reader itself (tail / journalctl) was refused access.
     *
     * Only the readers' own messages are matched: log lines such as
     * "Permission denied (publickey)" are normal content, not an access problem.
     */
    public function isUnreadableLogOutput(string $output): bool
    {
        return (bool) preg_match(
            '/^(tail: cannot open .+ Permission denied|dd: failed to open .+ Permission denied|Hint: You are currently not seeing messages from other users|No journal files were opened due to insufficient permissions)/mi',
            $output
        );
    }

    /**
     * Replace the server's previous log snapshots with the latest ones, so old
     * scans never resurface in the UI or in log-driven recommendations.
     *
     * @param  array<int, array{log_type: string, file_path: string, summary: array, raw_tail: string, parsed_issues: array}>  $logEntries
     * @return array<int, ServerLog>
     */
    public function replaceServerLogs(Server $server, array $logEntries): array
    {
        return DB::transaction(function () use ($server, $logEntries): array {
            ServerLog::where('server_id', $server->id)->delete();

            return array_map(
                fn (array $entry): ServerLog => ServerLog::create(['server_id' => $server->id] + $entry),
                $logEntries
            );
        });
    }

    /**
     * Parse access logs (Nginx / Apache common & combined format)
     */
    public function parseWebAccessLog(string $logText, string $type = 'nginx_access'): array
    {
        $lines = explode("\n", trim($logText));
        $statusCounts = ['2xx' => 0, '3xx' => 0, '4xx' => 0, '5xx' => 0];
        $specificStatuses = [];
        $suspiciousProbes = 0;
        $loginPosts = 0;
        $probedPaths = [];
        $ipFrequency = [];
        $issues = [];

        foreach ($lines as $line) {
            if (empty(trim($line))) {
                continue;
            }

            // Pattern for standard combined log: IP - - [date] "METHOD /url HTTP/x" STATUS BYTES
            if (preg_match('/^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"([A-Z]+)\s+([^"\s]+)[^"]*"\s+(\d{3})\s+(\d+|-)/', $line, $m)) {
                $ip = $m[1];
                $url = $m[4];
                $status = (int) $m[5];

                if ($m[3] === 'POST' && preg_match('#/(wp-login\.php|xmlrpc\.php|administrator/index\.php|user/login)#i', $url)) {
                    $loginPosts++;
                }

                $ipFrequency[$ip] = ($ipFrequency[$ip] ?? 0) + 1;
                $specificStatuses[$status] = ($specificStatuses[$status] ?? 0) + 1;

                if ($status >= 200 && $status < 300) {
                    $statusCounts['2xx']++;
                } elseif ($status >= 300 && $status < 400) {
                    $statusCounts['3xx']++;
                } elseif ($status >= 400 && $status < 500) {
                    $statusCounts['4xx']++;
                } elseif ($status >= 500 && $status < 600) {
                    $statusCounts['5xx']++;
                }

                // Check malicious scanning
                if (preg_match('/\.(env|git|svn|bak|sql|phpmyadmin|wp-login|xmlrpc|boaform)|eval-stdin\.php|\.aws\/|\/cgi-bin\/|shell\.php|wp-config|\.DS_Store|vendor\/phpunit/i', $url)) {
                    $suspiciousProbes++;
                    $path = strtok($url, '?');
                    $probedPaths[$path] = ($probedPaths[$path] ?? 0) + 1;
                }
            }
        }

        arsort($probedPaths);

        arsort($ipFrequency);
        $topIps = array_slice($ipFrequency, 0, 5, true);

        if (($statusCounts['5xx'] ?? 0) > 0) {
            $issues[] = [
                'type' => 'server_error_5xx',
                'level' => 'critical',
                'message' => "Detected {$statusCounts['5xx']} HTTP 5xx errors in access logs. Indicates backend downtime, PHP crashing, or database timeout.",
            ];
        }

        if ($suspiciousProbes > 10) {
            $issues[] = [
                'type' => 'probing_attacks',
                'level' => 'warning',
                'message' => "Detected {$suspiciousProbes} exploit probing / scanner bot requests (.env, git, phpmyadmin, wp-login). Enabling Fail2ban or a Web Application Firewall (WAF) is strongly advised.",
            ];
        }

        if ($loginPosts > 30) {
            $issues[] = [
                'type' => 'web_login_flood',
                'level' => 'warning',
                'count' => $loginPosts,
                'message' => "Detected {$loginPosts} POST requests to login or XML-RPC endpoints (wp-login.php, xmlrpc.php). This looks like password guessing against a web application.",
            ];
        }

        return [
            'summary' => [
                'total_analyzed' => count($lines),
                'status_distribution' => $statusCounts,
                'status_details' => $specificStatuses,
                'suspicious_probes' => $suspiciousProbes,
                'top_probed_paths' => array_slice($probedPaths, 0, 5, true),
                'login_post_requests' => $loginPosts,
                'top_client_ips' => $topIps,
            ],
            'issues' => $issues,
        ];
    }

    /**
     * Parse Nginx error log
     */
    public function parseNginxErrorLog(string $logText): array
    {
        $lines = explode("\n", trim($logText));
        $badGatewayCount = 0;
        $connectionRefused = 0;
        $clientClosed = 0;
        $workerExhausted = 0;
        $issues = [];

        foreach ($lines as $line) {
            if (empty(trim($line))) {
                continue;
            }

            if (stripos($line, 'connect() failed (111: Connection refused)') !== false) {
                $connectionRefused++;
            }
            if (stripos($line, '502 Bad Gateway') !== false || stripos($line, 'upstream prematurely closed connection') !== false) {
                $badGatewayCount++;
            }
            if (stripos($line, 'client intended to send too large body') !== false) {
                $clientClosed++;
            }
            if (stripos($line, 'worker_connections are not enough') !== false) {
                $workerExhausted++;
            }
        }

        if ($badGatewayCount > 0) {
            $issues[] = [
                'type' => 'upstream_bad_gateway',
                'level' => 'critical',
                'message' => "Detected {$badGatewayCount} incident(s) of 502 Bad Gateway / upstream premature close. PHP-FPM worker pool is exhausted or crashing due to memory limits.",
            ];
        }

        if ($connectionRefused > 0) {
            $issues[] = [
                'type' => 'connection_refused',
                'level' => 'critical',
                'message' => "Nginx failed to reach backend socket/port (Connection refused {$connectionRefused}x). Ensure PHP-FPM or upstream service is running.",
            ];
        }

        if ($workerExhausted > 0) {
            $issues[] = [
                'type' => 'worker_connections_exhausted',
                'level' => 'critical',
                'message' => 'Nginx worker_connections are not enough! Connection capacity exhausted, dropping incoming web requests.',
            ];
        }

        return [
            'summary' => [
                'bad_gateway_errors' => $badGatewayCount,
                'connection_refused_errors' => $connectionRefused,
                'body_too_large_errors' => $clientClosed,
                'worker_exhausted_errors' => $workerExhausted,
            ],
            'issues' => $issues,
        ];
    }

    /**
     * Parse Auth / SSH log for brute force attacks
     */
    public function parseAuthLog(string $logText): array
    {
        $lines = explode("\n", trim($logText));
        $failedLogins = 0;
        $attackerIps = [];
        $targetedUsers = [];
        $acceptedLogins = 0;
        $passwordLogins = 0;
        $rootPasswordLogins = 0;
        $invalidUsers = 0;
        $sudoFailures = 0;
        $acceptedFrom = [];
        $issues = [];

        foreach ($lines as $line) {
            if (empty(trim($line))) {
                continue;
            }

            if (preg_match('/Failed (password|publickey) for (invalid user )?(\S+) from (\S+) port (\d+)/i', $line, $m)) {
                $failedLogins++;
                $user = $m[3];
                $ip = $m[4];

                $attackerIps[$ip] = ($attackerIps[$ip] ?? 0) + 1;
                $targetedUsers[$user] = ($targetedUsers[$user] ?? 0) + 1;
            }

            if (preg_match('/Accepted (password|publickey|keyboard-interactive\/pam) for (\S+) from (\S+) port (\d+)/i', $line, $m)) {
                $acceptedLogins++;
                $acceptedFrom[$m[3]] = true;
                if (strtolower($m[1]) !== 'publickey') {
                    $passwordLogins++;
                    if ($m[2] === 'root') {
                        $rootPasswordLogins++;
                    }
                }
            }

            if (preg_match('/\bInvalid user \S+ from /', $line)) {
                $invalidUsers++;
            }

            if (stripos($line, 'sudo:') !== false && (stripos($line, 'authentication failure') !== false || stripos($line, 'incorrect password attempt') !== false)) {
                $sudoFailures++;
            }
        }

        $compromised = array_filter(array_keys($acceptedFrom), fn (string $ip): bool => ($attackerIps[$ip] ?? 0) >= 5);
        if ($compromised !== []) {
            $ip = reset($compromised);
            $issues[] = [
                'type' => 'login_after_failures',
                'level' => 'critical',
                'count' => $attackerIps[$ip],
                'message' => "A login succeeded from {$ip} after {$attackerIps[$ip]} failed attempts from the same address. The account password may have been guessed: check the account and its recent activity.",
            ];
        }

        if ($rootPasswordLogins > 0) {
            $issues[] = [
                'type' => 'root_password_login',
                'level' => 'critical',
                'count' => $rootPasswordLogins,
                'message' => "Root logged in over SSH with a password {$rootPasswordLogins}x. Root should only be reachable with a key, or not at all.",
            ];
        }

        if ($sudoFailures >= 5) {
            $issues[] = [
                'type' => 'sudo_failures',
                'level' => 'warning',
                'count' => $sudoFailures,
                'message' => "Detected {$sudoFailures} failed sudo authentications. A logged-in account may be trying to gain root with guessed passwords.",
            ];
        }

        arsort($attackerIps);
        $topAttackers = array_slice($attackerIps, 0, 5, true);

        if ($failedLogins > 10) {
            $issues[] = [
                'type' => 'ssh_brute_force',
                'level' => 'critical',
                'message' => "Detected SSH Brute-Force attack with {$failedLogins} failed login attempts. Top attacker IPs: ".implode(', ', array_keys($topAttackers)).'. Disable Password Authentication and enable Fail2ban immediately.',
            ];
        }

        return [
            'summary' => [
                'total_failed_logins' => $failedLogins,
                'top_attacker_ips' => $topAttackers,
                'targeted_usernames' => array_slice($targetedUsers, 0, 5, true),
                'accepted_logins' => $acceptedLogins,
                'password_logins' => $passwordLogins,
                'root_password_logins' => $rootPasswordLogins,
                'invalid_user_attempts' => $invalidUsers,
                'sudo_failures' => $sudoFailures,
            ],
            'issues' => $issues,
        ];
    }

    /**
     * Number of lines matching each regular expression, keyed like the given patterns.
     *
     * @param  array<string, string>  $patterns  name => regex
     * @return array<string, int>
     */
    protected function countLines(string $logText, array $patterns): array
    {
        $counts = array_fill_keys(array_keys($patterns), 0);

        foreach (explode("\n", trim($logText)) as $line) {
            if (trim($line) === '') {
                continue;
            }
            foreach ($patterns as $name => $pattern) {
                if (preg_match($pattern, $line)) {
                    $counts[$name]++;
                }
            }
        }

        return $counts;
    }

    /**
     * @param  'critical'|'warning'  $level
     * @return array{type: string, level: string, count: int, message: string}
     */
    protected function issue(string $type, string $level, int $count, string $message): array
    {
        return ['type' => $type, 'level' => $level, 'count' => $count, 'message' => $message];
    }

    /**
     * Apache error log: worker exhaustion, crashing children and PHP fatal errors.
     */
    public function parseApacheErrorLog(string $logText): array
    {
        $counts = $this->countLines($logText, [
            'max_request_workers' => '/reached (MaxRequestWorkers|MaxClients) setting/i',
            'segfaults' => '/exit signal (Segmentation fault|Bus error|Aborted)/i',
            'php_fatal_errors' => '/PHP (Fatal error|Parse error)/i',
            'proxy_errors' => '/AH0\d+: (?:HTTP: )?failed to make connection to backend|\(111\)Connection refused.*proxy/i',
        ]);
        $issues = [];

        if ($counts['max_request_workers'] > 0) {
            $issues[] = $this->issue('apache_max_workers', 'critical', $counts['max_request_workers'], "Apache reached its MaxRequestWorkers limit ({$counts['max_request_workers']}x). New visitors wait or get errors while all workers are busy: slow PHP, slow database or too small a limit.");
        }
        if ($counts['segfaults'] > 0) {
            $issues[] = $this->issue('apache_segfault', 'critical', $counts['segfaults'], "Apache child processes crashed ({$counts['segfaults']}x). A faulty module or PHP extension is the usual cause.");
        }
        if ($counts['php_fatal_errors'] >= 3) {
            $issues[] = $this->issue('php_fatal_errors', 'warning', $counts['php_fatal_errors'], "PHP fatal errors in the Apache log ({$counts['php_fatal_errors']}x). Applications are crashing on requests: read the log lines for the failing file and message.");
        }
        if ($counts['proxy_errors'] > 0) {
            $issues[] = $this->issue('proxy_backend_down', 'critical', $counts['proxy_errors'], "Apache could not reach a backend it proxies to ({$counts['proxy_errors']}x). Check that the application server behind the proxy is running.");
        }

        return ['summary' => $counts, 'issues' => $issues];
    }

    /**
     * PHP-FPM log: exhausted pools, crashed and timed-out workers.
     */
    public function parsePhpFpmLog(string $logText): array
    {
        $counts = $this->countLines($logText, [
            'max_children_reached' => '/reached pm\.max_children setting/i',
            'worker_crashes' => '/child \d+ exited on signal (?:6|7|9|11)/i',
            'timeouts' => '/execution timed out|terminated by timeout|request_terminate_timeout/i',
            'fatal_errors' => '/PHP (Fatal error|Parse error)/i',
        ]);
        $issues = [];

        if ($counts['max_children_reached'] > 0) {
            $issues[] = $this->issue('php_fpm_max_children', 'critical', $counts['max_children_reached'], "PHP-FPM ran out of workers (pm.max_children reached {$counts['max_children_reached']}x). Requests queue up and visitors see 502/504 errors.");
        }
        if ($counts['worker_crashes'] > 0) {
            $issues[] = $this->issue('php_fpm_crashes', 'critical', $counts['worker_crashes'], "PHP-FPM workers crashed with a signal ({$counts['worker_crashes']}x). Look for a broken PHP extension, a memory limit kill or a faulty opcache.");
        }
        if ($counts['timeouts'] > 0) {
            $issues[] = $this->issue('php_fpm_timeouts', 'warning', $counts['timeouts'], "PHP scripts were stopped for running too long ({$counts['timeouts']}x). Slow queries or external calls are blocking workers.");
        }
        if ($counts['fatal_errors'] >= 3) {
            $issues[] = $this->issue('php_fatal_errors', 'warning', $counts['fatal_errors'], "PHP fatal errors in the PHP-FPM log ({$counts['fatal_errors']}x). Read the log lines for the failing file and message.");
        }

        return ['summary' => $counts, 'issues' => $issues];
    }

    /**
     * MySQL / MariaDB error log: connection limit, crashes, memory and password guessing.
     */
    public function parseMysqlLog(string $logText): array
    {
        $counts = $this->countLines($logText, [
            'too_many_connections' => '/Too many connections/i',
            'crashes' => '/mysqld got signal|mariadbd got signal|Database page corruption|InnoDB: .*(corrupt|crash recovery)|was not shut down normally/i',
            'out_of_memory' => '/Out of memory|Cannot allocate memory/i',
            'access_denied' => '/Access denied for user/i',
            'errors' => '/\[ERROR\]/',
        ]);
        $issues = [];

        if ($counts['too_many_connections'] > 0) {
            $issues[] = $this->issue('mysql_too_many_connections', 'critical', $counts['too_many_connections'], "The database refused connections because max_connections was reached ({$counts['too_many_connections']}x). Applications get connection errors during peaks.");
        }
        if ($counts['crashes'] > 0) {
            $issues[] = $this->issue('mysql_crash', 'critical', $counts['crashes'], "The database crashed or restarted after an unclean shutdown ({$counts['crashes']}x). Check the log for the cause (memory, disk, corruption) before the next peak.");
        }
        if ($counts['out_of_memory'] > 0) {
            $issues[] = $this->issue('db_out_of_memory', 'critical', $counts['out_of_memory'], "The database could not get memory ({$counts['out_of_memory']}x). Lower its buffer sizes, add swap or add RAM.");
        }
        if ($counts['access_denied'] > 20) {
            $issues[] = $this->issue('db_auth_failures', 'warning', $counts['access_denied'], "Many failed database logins ({$counts['access_denied']}x). Either an application has a wrong password or someone is guessing passwords: check the source addresses and keep the port closed to the internet.");
        }

        return ['summary' => $counts, 'issues' => $issues];
    }

    /**
     * PostgreSQL log: connection limit, panics, memory, disk space and password guessing.
     */
    public function parsePostgresqlLog(string $logText): array
    {
        $counts = $this->countLines($logText, [
            'too_many_clients' => '/too many clients already|remaining connection slots are reserved/i',
            'panics' => '/\bPANIC:/',
            'out_of_memory' => '/out of memory|could not fork new process/i',
            'disk_full' => '/No space left on device/i',
            'auth_failures' => '/password authentication failed|no pg_hba\.conf entry/i',
            'errors' => '/\b(ERROR|FATAL):/',
        ]);
        $issues = [];

        if ($counts['too_many_clients'] > 0) {
            $issues[] = $this->issue('postgresql_too_many_clients', 'critical', $counts['too_many_clients'], "PostgreSQL refused connections because max_connections was reached ({$counts['too_many_clients']}x). Add a connection pooler (PgBouncer) or fix leaking connections.");
        }
        if ($counts['panics'] > 0) {
            $issues[] = $this->issue('postgresql_panic', 'critical', $counts['panics'], "PostgreSQL logged PANIC ({$counts['panics']}x), meaning the server aborted. Read the lines around it: disk or memory problems are the usual cause.");
        }
        if ($counts['out_of_memory'] > 0) {
            $issues[] = $this->issue('db_out_of_memory', 'critical', $counts['out_of_memory'], "PostgreSQL could not get memory ({$counts['out_of_memory']}x). Lower work_mem or shared_buffers, add swap or add RAM.");
        }
        if ($counts['disk_full'] > 0) {
            $issues[] = $this->issue('db_disk_full', 'critical', $counts['disk_full'], "PostgreSQL ran out of disk space ({$counts['disk_full']}x). Writes fail until space is freed.");
        }
        if ($counts['auth_failures'] > 20) {
            $issues[] = $this->issue('db_auth_failures', 'warning', $counts['auth_failures'], "Many failed database logins ({$counts['auth_failures']}x). Either an application has a wrong password or someone is guessing passwords: check the source addresses and keep the port closed to the internet.");
        }

        return ['summary' => $counts, 'issues' => $issues];
    }

    /**
     * Redis log: failed saves, memory limit hits and attack warnings.
     */
    public function parseRedisLog(string $logText): array
    {
        $counts = $this->countLines($logText, [
            'misconf' => '/MISCONF|Failed opening the (RDB|temp) file|Error moving temp DB file/i',
            'out_of_memory' => '/OOM command not allowed/i',
            'fork_failed' => '/Can\'t save in background: fork|Background saving error/i',
            'attacks' => '/Possible SECURITY ATTACK detected/i',
            'overcommit' => '/overcommit_memory is set to 0/i',
        ]);
        $issues = [];

        if ($counts['misconf'] > 0) {
            $issues[] = $this->issue('redis_misconf', 'critical', $counts['misconf'], "Redis cannot save its data to disk ({$counts['misconf']}x) and refuses writes. Check free disk space and the permissions of the Redis data directory.");
        }
        if ($counts['out_of_memory'] > 0) {
            $issues[] = $this->issue('redis_oom', 'critical', $counts['out_of_memory'], "Redis hit its maxmemory limit and rejected writes ({$counts['out_of_memory']}x). Raise maxmemory or set an eviction policy such as allkeys-lru for caches.");
        }
        if ($counts['fork_failed'] > 0 || $counts['overcommit'] > 0) {
            $issues[] = $this->issue('redis_fork_failed', 'warning', max($counts['fork_failed'], $counts['overcommit']), 'Redis background saves can fail under low memory because vm.overcommit_memory is 0. Set vm.overcommit_memory = 1.');
        }
        if ($counts['attacks'] > 0) {
            $issues[] = $this->issue('redis_attack', 'critical', $counts['attacks'], 'Redis reported a possible security attack (cross-protocol scripting). Someone is sending HTTP requests to the Redis port: make sure it is not reachable from the internet.');
        }

        return ['summary' => $counts, 'issues' => $issues];
    }

    /**
     * Fail2ban log: how many addresses were banned, per jail. Informational only.
     */
    public function parseFail2banLog(string $logText): array
    {
        $bans = 0;
        $jails = [];
        $ips = [];

        foreach (explode("\n", trim($logText)) as $line) {
            if (preg_match('/\[([\w-]+)\]\s+Ban\s+(\S+)/', $line, $m)) {
                $bans++;
                $jails[$m[1]] = ($jails[$m[1]] ?? 0) + 1;
                $ips[$m[2]] = ($ips[$m[2]] ?? 0) + 1;
            }
        }
        arsort($jails);
        arsort($ips);

        return [
            'summary' => [
                'recent_bans' => $bans,
                'bans_per_jail' => $jails,
                'top_banned_ips' => array_slice($ips, 0, 5, true),
            ],
            'issues' => [],
        ];
    }

    /**
     * Parse Syslog for kernel / OOM issues
     */
    public function parseSyslog(string $logText): array
    {
        $lines = explode("\n", trim($logText));
        $oomKills = 0;
        $diskErrors = 0;
        $segfaults = 0;
        $hungTasks = 0;
        $readOnlyRemounts = 0;
        $failedUnits = [];
        $issues = [];

        foreach ($lines as $line) {
            if (empty(trim($line))) {
                continue;
            }

            if (stripos($line, 'Out of memory: Kill process') !== false || stripos($line, 'invoked oom-killer') !== false) {
                $oomKills++;
            }
            if (stripos($line, 'EXT4-fs error') !== false || stripos($line, 'I/O error') !== false) {
                $diskErrors++;
            }
            if (stripos($line, 'segfault at') !== false) {
                $segfaults++;
            }
            if (preg_match('/blocked for more than \d+ seconds/i', $line)) {
                $hungTasks++;
            }
            if (stripos($line, 'Remounting filesystem read-only') !== false || stripos($line, 'remounted read-only') !== false) {
                $readOnlyRemounts++;
            }
            if (preg_match('/([\w@.-]+\.service): (?:Failed with result|Main process exited, code=\w+, status=\d+\/(?!SUCCESS))/i', $line, $m)) {
                $failedUnits[$m[1]] = ($failedUnits[$m[1]] ?? 0) + 1;
            }
        }

        if ($readOnlyRemounts > 0) {
            $issues[] = [
                'type' => 'filesystem_readonly',
                'level' => 'critical',
                'count' => $readOnlyRemounts,
                'message' => "A filesystem was remounted read-only by the kernel ({$readOnlyRemounts}x). This usually follows disk errors: the server can no longer write data. Check the disk and back up now.",
            ];
        }

        if ($hungTasks > 0) {
            $issues[] = [
                'type' => 'kernel_hung_task',
                'level' => 'critical',
                'count' => $hungTasks,
                'message' => "The kernel reported tasks blocked for more than two minutes ({$hungTasks}x). Typical causes are a failing disk, a stuck network mount or heavy I/O wait.",
            ];
        }

        if ($segfaults > 0) {
            $issues[] = [
                'type' => 'app_segfault',
                'level' => 'warning',
                'count' => $segfaults,
                'message' => "Programs crashed with a segmentation fault ({$segfaults}x). A broken PHP extension, a bad package update or faulty RAM can cause this.",
            ];
        }

        if ($failedUnits !== []) {
            arsort($failedUnits);
            $names = implode(', ', array_slice(array_keys($failedUnits), 0, 5));
            $issues[] = [
                'type' => 'service_failures',
                'level' => 'warning',
                'count' => array_sum($failedUnits),
                'message' => 'systemd services failed or exited with an error: '.$names.'. Check each with "systemctl status NAME" and "journalctl -u NAME".',
            ];
        }

        if ($oomKills > 0) {
            $issues[] = [
                'type' => 'out_of_memory_killed',
                'level' => 'critical',
                'message' => "Linux Kernel OOM-Killer killed processes due to memory exhaustion ({$oomKills}x incidents). Add Swap Memory or upgrade server RAM.",
            ];
        }

        return [
            'summary' => [
                'oom_killer_incidents' => $oomKills,
                'disk_io_errors' => $diskErrors,
                'segfaults' => $segfaults,
                'hung_tasks' => $hungTasks,
                'readonly_remounts' => $readOnlyRemounts,
                'failed_services' => array_slice($failedUnits, 0, 5, true),
            ],
            'issues' => $issues,
        ];
    }
}
