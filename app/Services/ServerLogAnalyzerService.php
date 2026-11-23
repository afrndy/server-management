<?php

namespace App\Services;

use App\Models\Server;
use App\Models\ServerLog;
use Illuminate\Support\Facades\DB;

class ServerLogAnalyzerService
{
    /**
     * Read and analyze remote logs via SSH (as root when available).
     *
     * Logs that exist but cannot be read are reported as unreadable instead of
     * being stored as an empty (and misleadingly "clean") log.
     *
     * @return array{logs: array<int, ServerLog>, unreadable: array<int, string>}
     */
    public function analyzeLogs(Server $server, SshService $ssh): array
    {
        $sources = [
            [
                'log_type' => 'nginx_access',
                'label' => 'Nginx access log',
                'file_path' => '/var/log/nginx/access.log',
                'command' => 'test -f /var/log/nginx/access.log && tail -n 250 /var/log/nginx/access.log 2>&1 || echo "not_found"',
                'parser' => fn (string $text): array => $this->parseWebAccessLog($text, 'nginx_access'),
            ],
            [
                'log_type' => 'nginx_error',
                'label' => 'Nginx error log',
                'file_path' => '/var/log/nginx/error.log',
                'command' => 'test -f /var/log/nginx/error.log && tail -n 250 /var/log/nginx/error.log 2>&1 || echo "not_found"',
                'parser' => fn (string $text): array => $this->parseNginxErrorLog($text),
            ],
            [
                'log_type' => 'apache_access',
                'label' => 'Apache access log',
                'file_path' => '/var/log/apache2/access.log',
                'command' => '(test -f /var/log/apache2/access.log && tail -n 250 /var/log/apache2/access.log 2>&1) || (test -f /var/log/httpd/access_log && tail -n 250 /var/log/httpd/access_log 2>&1) || echo "not_found"',
                'parser' => fn (string $text): array => $this->parseWebAccessLog($text, 'apache_access'),
            ],
            [
                'log_type' => 'auth',
                'label' => 'SSH auth log (auth.log / secure)',
                'file_path' => '/var/log/auth.log',
                'command' => '(test -f /var/log/auth.log && tail -n 250 /var/log/auth.log 2>&1) || (test -f /var/log/secure && tail -n 250 /var/log/secure 2>&1) || echo "not_found"',
                'parser' => fn (string $text): array => $this->parseAuthLog($text),
            ],
            [
                'log_type' => 'syslog',
                'label' => 'System / kernel log (journal / syslog)',
                'file_path' => '/var/log/syslog',
                'command' => '(which journalctl >/dev/null 2>&1 && journalctl -n 100 -p err..emerg --no-pager 2>&1) || (test -f /var/log/syslog && tail -n 100 /var/log/syslog 2>&1) || echo "not_found"',
                'parser' => fn (string $text): array => $this->parseSyslog($text),
            ],
        ];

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
                'raw_tail' => $output,
                'parsed_issues' => $parsed['issues'],
            ];
        }

        return [
            'logs' => $this->replaceServerLogs($server, $logEntries),
            'unreadable' => $unreadable,
        ];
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
            '/^(tail: cannot open .+ Permission denied|Hint: You are currently not seeing messages from other users|No journal files were opened due to insufficient permissions)/mi',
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
    protected function replaceServerLogs(Server $server, array $logEntries): array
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
                if (preg_match('/\.(env|git|svn|bak|sql|phpmyadmin|wp-login|xmlrpc|boaform)/i', $url)) {
                    $suspiciousProbes++;
                }
            }
        }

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

        return [
            'summary' => [
                'total_analyzed' => count($lines),
                'status_distribution' => $statusCounts,
                'status_details' => $specificStatuses,
                'suspicious_probes' => $suspiciousProbes,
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
            ],
            'issues' => $issues,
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
            ],
            'issues' => $issues,
        ];
    }
}
