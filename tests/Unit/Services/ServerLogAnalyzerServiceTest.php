<?php

namespace Tests\Unit\Services;

use App\Services\RecommendationEngineService;
use App\Services\ServerLogAnalyzerService;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

class ServerLogAnalyzerServiceTest extends TestCase
{
    #[TestWith(["tail: cannot open '/var/log/auth.log' for reading: Permission denied\nnot_found"])]
    #[TestWith(["Hint: You are currently not seeing messages from other users and the system.\n-- No entries --"])]
    #[TestWith(['No journal files were opened due to insufficient permissions.'])]
    #[TestWith(["dd: failed to open '/var/log/redis/redis-server.log': Permission denied"])]
    public function test_reader_permission_errors_mark_log_as_unreadable(string $output): void
    {
        $this->assertTrue((new ServerLogAnalyzerService)->isUnreadableLogOutput($output));
    }

    #[TestWith(["STATEMENT:  CREATE ROLE app LOGIN PASSWORD 'S3cret!'", 'STATEMENT:  CREATE ROLE app LOGIN PASSWORD <redacted>'])]
    #[TestWith(["ALTER USER 'app'@'%' IDENTIFIED BY 'S3cret!'", "ALTER USER 'app'@'%' IDENTIFIED BY <redacted>"])]
    #[TestWith(['dsn host=db password=S3cret! dbname=app', 'dsn host=db password=<redacted> dbname=app'])]
    #[TestWith(['Accepted password for root from 203.0.113.7 port 22', 'Accepted password for root from 203.0.113.7 port 22'])]
    #[TestWith(['sudo:  admin : TTY=pts/0 ; PWD=/home/admin ; USER=root ; COMMAND=/usr/bin/mysql -uroot -pS3cr3t', 'sudo:  admin : TTY=pts/0 ; PWD=<redacted> ; USER=root ; COMMAND=/usr/bin/mysql <arguments redacted>'])]
    #[TestWith(['sudo:  admin : USER=root ; COMMAND=/usr/bin/apt', 'sudo:  admin : USER=root ; COMMAND=/usr/bin/apt'])]
    #[TestWith(['CRON[42]: (root) CMD (mysqldump -uroot -pS3cr3t app > /backup/app.sql)', 'CRON[42]: (root) CMD (mysqldump -uroot -p<redacted> app > /backup/app.sql)'])]
    #[TestWith(['mysqladmin --password S3cr3t status', 'mysqladmin --password <redacted> status'])]
    #[TestWith(['"GET /api/orders?page=2&token=abc123 HTTP/1.1" 200', '"GET /api/orders?page=2&token=<redacted> HTTP/1.1" 200'])]
    #[TestWith(['"GET /reset-password/9f8e7d6c HTTP/1.1" 200', '"GET /reset-password/<redacted> HTTP/1.1" 200'])]
    #[TestWith(['Authorization: Bearer eyJhbGciOiJIUzI1NiJ9', 'Authorization: Bearer <redacted>'])]
    #[TestWith(['curl -u deploy:Hunter2 https://ci.example', 'curl -u deploy:<redacted> https://ci.example'])]
    #[TestWith(['pull https://bot:S3cr3t@registry.example/v2', 'pull https://bot:<redacted>@registry.example/v2'])]
    #[TestWith(['sshpass -p Hunter2 ssh deploy@10.0.0.9', 'sshpass -p <redacted> ssh deploy@10.0.0.9'])]
    #[TestWith(["echo 'Hunter2' | sudo -S systemctl restart nginx", 'echo <redacted> | sudo -S systemctl restart nginx'])]
    #[TestWith(['mkdir -p /var/www/app', 'mkdir -p /var/www/app'])]
    public function test_passwords_in_log_lines_are_redacted(string $line, string $expected): void
    {
        $this->assertSame($expected, (new ServerLogAnalyzerService)->redactSecrets($line));
    }

    /**
     * @param  array{issues: array<int, array<string, mixed>>}  $parsed
     * @return array<int, string>
     */
    protected function issueTypes(array $parsed): array
    {
        return array_column($parsed['issues'], 'type');
    }

    protected function repeat(string $line, int $times): string
    {
        return implode("\n", array_fill(0, $times, $line));
    }

    public function test_apache_error_log_finds_worker_exhaustion_crashes_and_php_fatals(): void
    {
        $log = implode("\n", [
            '[mpm_event:error] [pid 1] AH00484: server reached MaxRequestWorkers setting, consider raising the MaxRequestWorkers setting',
            '[core:notice] [pid 1] AH00052: child pid 99 exit signal Segmentation fault (11)',
            $this->repeat('[php:error] PHP Fatal error:  Uncaught Error in /var/www/app.php:10', 3),
        ]);

        $parsed = (new ServerLogAnalyzerService)->parseApacheErrorLog($log);

        $this->assertEqualsCanonicalizing(['apache_max_workers', 'apache_segfault', 'php_fatal_errors'], $this->issueTypes($parsed));
        $this->assertSame(1, $parsed['summary']['max_request_workers']);
        $this->assertSame(3, $parsed['summary']['php_fatal_errors']);
    }

    public function test_few_php_fatal_errors_are_not_reported(): void
    {
        $parsed = (new ServerLogAnalyzerService)->parseApacheErrorLog($this->repeat('PHP Fatal error: x', 2));

        $this->assertSame([], $parsed['issues']);
    }

    public function test_php_fpm_log_finds_exhausted_pool_crashes_and_timeouts(): void
    {
        $log = implode("\n", [
            '[23-Nov-2026 10:00:00] WARNING: [pool www] server reached pm.max_children setting (5), consider raising it',
            '[23-Nov-2026 10:00:01] WARNING: [pool www] child 123 exited on signal 11 (SIGSEGV) after 20.1 seconds from start',
            "[23-Nov-2026 10:00:02] WARNING: [pool www] child 124, script '/var/www/x.php' (request: \"GET /x.php\") execution timed out (31.2 sec), terminating",
        ]);

        $parsed = (new ServerLogAnalyzerService)->parsePhpFpmLog($log);

        $this->assertEqualsCanonicalizing(['php_fpm_max_children', 'php_fpm_crashes', 'php_fpm_timeouts'], $this->issueTypes($parsed));
    }

    public function test_mysql_log_finds_connection_limit_crash_and_password_guessing(): void
    {
        $log = implode("\n", [
            '2026-11-23 10:00:00 12 [Warning] Too many connections',
            'mariadbd got signal 11 ;',
            'InnoDB: Database page corruption on disk or a failed file read',
            $this->repeat("2026-11-23 10:00:01 15 [Warning] Access denied for user 'root'@'203.0.113.9' (using password: YES)", 21),
        ]);

        $parsed = (new ServerLogAnalyzerService)->parseMysqlLog($log);

        $this->assertEqualsCanonicalizing(['mysql_too_many_connections', 'mysql_crash', 'db_auth_failures'], $this->issueTypes($parsed));
        $this->assertSame(21, $parsed['summary']['access_denied']);
    }

    public function test_a_few_database_login_failures_are_normal_noise(): void
    {
        $parsed = (new ServerLogAnalyzerService)->parseMysqlLog($this->repeat("[Warning] Access denied for user 'app'@'localhost'", 5));

        $this->assertSame([], $parsed['issues']);
    }

    public function test_postgresql_log_finds_connection_limit_panic_and_full_disk(): void
    {
        $log = implode("\n", [
            '2026-11-23 10:00:00 UTC [9] FATAL:  sorry, too many clients already',
            '2026-11-23 10:00:01 UTC [1] PANIC:  could not write to file "pg_wal/xlogtemp.1": No space left on device',
        ]);

        $parsed = (new ServerLogAnalyzerService)->parsePostgresqlLog($log);

        $this->assertEqualsCanonicalizing(['postgresql_too_many_clients', 'postgresql_panic', 'db_disk_full'], $this->issueTypes($parsed));
    }

    public function test_redis_log_finds_failed_saves_memory_limit_and_attacks(): void
    {
        $log = implode("\n", [
            'MISCONF Redis is configured to save RDB snapshots, but it is currently not able to persist on disk',
            'OOM command not allowed when used memory > maxmemory.',
            "Can't save in background: fork: Cannot allocate memory",
            'Possible SECURITY ATTACK detected. It looks like somebody is sending POST or Host: commands to Redis.',
        ]);

        $parsed = (new ServerLogAnalyzerService)->parseRedisLog($log);

        $this->assertEqualsCanonicalizing(['redis_misconf', 'redis_oom', 'redis_fork_failed', 'redis_attack'], $this->issueTypes($parsed));
    }

    public function test_fail2ban_log_counts_bans_per_jail_without_raising_issues(): void
    {
        $log = implode("\n", [
            '2026-11-23 10:00:00,100 fail2ban.actions [1]: NOTICE  [sshd] Ban 203.0.113.7',
            '2026-11-23 10:00:01,100 fail2ban.actions [1]: NOTICE  [sshd] Ban 203.0.113.8',
            '2026-11-23 10:00:02,100 fail2ban.actions [1]: NOTICE  [nginx-botsearch] Ban 203.0.113.7',
            '2026-11-23 10:00:03,100 fail2ban.actions [1]: NOTICE  [sshd] Unban 203.0.113.7',
        ]);

        $parsed = (new ServerLogAnalyzerService)->parseFail2banLog($log);

        $this->assertSame(3, $parsed['summary']['recent_bans']);
        $this->assertSame(['sshd' => 2, 'nginx-botsearch' => 1], $parsed['summary']['bans_per_jail']);
        $this->assertSame(2, $parsed['summary']['top_banned_ips']['203.0.113.7']);
        $this->assertSame([], $parsed['issues']);
    }

    public function test_auth_log_flags_root_password_logins_and_successes_after_failures(): void
    {
        $log = implode("\n", [
            $this->repeat('Nov 23 10:00:00 web sshd[1]: Failed password for invalid user admin from 203.0.113.7 port 4000 ssh2', 6),
            'Nov 23 10:05:00 web sshd[2]: Accepted password for deploy from 203.0.113.7 port 4001 ssh2',
            'Nov 23 10:06:00 web sshd[3]: Accepted password for root from 198.51.100.4 port 4002 ssh2',
            'Nov 23 10:07:00 web sshd[4]: Accepted publickey for deploy from 198.51.100.5 port 4003 ssh2',
            $this->repeat('Nov 23 10:08:00 web sudo: bob : 3 incorrect password attempts ; TTY=pts/0', 5),
            'Nov 23 10:09:00 web sshd[5]: Invalid user test from 203.0.113.9 port 4004',
        ]);

        $parsed = (new ServerLogAnalyzerService)->parseAuthLog($log);

        $this->assertEqualsCanonicalizing(['login_after_failures', 'root_password_login', 'sudo_failures'], $this->issueTypes($parsed));
        $this->assertSame(3, $parsed['summary']['accepted_logins']);
        $this->assertSame(2, $parsed['summary']['password_logins']);
        $this->assertSame(1, $parsed['summary']['root_password_logins']);
        $this->assertSame(1, $parsed['summary']['invalid_user_attempts']);
        $this->assertSame(6, $parsed['summary']['total_failed_logins']);
    }

    public function test_key_based_logins_and_a_few_failures_raise_nothing(): void
    {
        $log = "Nov 23 10:00:00 web sshd[1]: Failed password for bob from 203.0.113.7 port 4000 ssh2\nNov 23 10:01:00 web sshd[2]: Accepted publickey for bob from 203.0.113.7 port 4001 ssh2";

        $this->assertSame([], (new ServerLogAnalyzerService)->parseAuthLog($log)['issues']);
    }

    public function test_syslog_finds_readonly_remounts_hung_tasks_segfaults_and_failed_services(): void
    {
        $log = implode("\n", [
            'kernel: EXT4-fs (sda1): Remounting filesystem read-only',
            'kernel: INFO: task jbd2/sda1-8:300 blocked for more than 120 seconds.',
            'kernel: php-fpm8.3[777]: segfault at 0 ip 00007f sp 00007ffc error 4 in libc.so.6',
            'systemd[1]: mariadb.service: Failed with result \'exit-code\'.',
            'systemd[1]: nginx.service: Main process exited, code=exited, status=1/FAILURE',
        ]);

        $parsed = (new ServerLogAnalyzerService)->parseSyslog($log);

        $this->assertEqualsCanonicalizing(['filesystem_readonly', 'kernel_hung_task', 'app_segfault', 'service_failures'], $this->issueTypes($parsed));
        $this->assertSame(['mariadb.service' => 1, 'nginx.service' => 1], $parsed['summary']['failed_services']);
    }

    public function test_web_access_log_reports_probed_paths_and_login_floods(): void
    {
        $probe = '203.0.113.7 - - [23/Nov/2026:10:00:00 +0000] "GET /.env HTTP/1.1" 404 10';
        $login = '203.0.113.8 - - [23/Nov/2026:10:00:00 +0000] "POST /wp-login.php HTTP/1.1" 200 512';
        $log = $this->repeat($probe, 11)."\n".$this->repeat($login, 31);

        $parsed = (new ServerLogAnalyzerService)->parseWebAccessLog($log);

        $this->assertContains('web_login_flood', $this->issueTypes($parsed));
        $this->assertContains('probing_attacks', $this->issueTypes($parsed));
        $this->assertSame(31, $parsed['summary']['login_post_requests']);
        $this->assertSame('/.env', array_key_first($parsed['summary']['top_probed_paths']));
    }

    public function test_every_new_issue_type_has_a_recommendation_rule(): void
    {
        $analyzer = new ServerLogAnalyzerService;
        $logs = [
            $analyzer->parseApacheErrorLog("server reached MaxRequestWorkers setting\nexit signal Segmentation fault\nfailed to make connection to backend: AH01114\n".$this->repeat('PHP Fatal error: x', 3)),
            $analyzer->parsePhpFpmLog("reached pm.max_children setting\nchild 1 exited on signal 11\nexecution timed out"),
            $analyzer->parseMysqlLog("Too many connections\nmysqld got signal 11\nOut of memory\n".$this->repeat('Access denied for user x', 21)),
            $analyzer->parsePostgresqlLog("too many clients already\nPANIC: x\nout of memory\nNo space left on device\n".$this->repeat('password authentication failed', 21)),
            $analyzer->parseRedisLog("MISCONF\nOOM command not allowed\nCan't save in background: fork\nPossible SECURITY ATTACK detected"),
            $analyzer->parseSyslog("Remounting filesystem read-only\nblocked for more than 120 seconds\nsegfault at 0\nx.service: Failed with result 'exit-code'"),
        ];

        $types = array_unique(array_merge(...array_map(fn (array $parsed): array => $this->issueTypes($parsed), $logs)));

        $this->assertGreaterThan(15, count($types));
        foreach ($types as $type) {
            foreach ([false, true] as $isRhel) {
                $rule = RecommendationEngineService::logIssueRule($type, $isRhel);
                $this->assertNotNull($rule, "No recommendation rule for log issue '{$type}'.");
                $this->assertNotSame('', $rule['fix']);
            }
        }
    }

    public function test_web_server_logs_are_read_from_every_matching_file(): void
    {
        $method = new \ReflectionMethod(ServerLogAnalyzerService::class, 'sources');
        $sources = array_column($method->invoke(new ServerLogAnalyzerService), 'command', 'log_type');

        $this->assertStringContainsString('ls -1d /var/log/nginx/*access*.log', $sources['nginx_access']);
        $this->assertStringContainsString('head -n 10', $sources['nginx_access']);
        $this->assertStringContainsString('tail -n 120', $sources['nginx_access']);
        $this->assertStringContainsString('/var/log/httpd/*error*log', $sources['apache_error']);
        $this->assertEqualsCanonicalizing(
            ['nginx_access', 'nginx_error', 'apache_access', 'apache_error', 'php_fpm', 'mysql', 'postgresql', 'redis', 'fail2ban', 'auth', 'syslog'],
            array_keys($sources)
        );
    }

    public function test_log_files_are_read_without_following_symlinks_or_splitting_names(): void
    {
        $method = new \ReflectionMethod(ServerLogAnalyzerService::class, 'sources');
        $fileReaders = array_filter(
            array_column($method->invoke(new ServerLogAnalyzerService), 'command'),
            fn (string $command): bool => str_starts_with($command, 'files=')
        );

        $this->assertCount(9, $fileReaders);
        foreach ($fileReaders as $command) {
            $this->assertStringContainsString('[ ! -L "$f" ]', $command);
            $this->assertStringContainsString('iflag=nofollow', $command);
            $this->assertStringContainsString('while IFS= read -r f', $command);
            $this->assertStringNotContainsString('for f in $files', $command);
        }
    }

    #[TestWith(['Nov 23 10:00:01 web sshd[123]: Connection closed by 203.0.113.7 port 51234 [preauth]: Permission denied (publickey)'])]
    #[TestWith(['2026/11/23 10:00:00 [crit] 77#77: *1 open() "/var/www/app/index.php" failed (13: Permission denied)'])]
    public function test_permission_denied_inside_log_content_is_still_readable(string $output): void
    {
        $this->assertFalse((new ServerLogAnalyzerService)->isUnreadableLogOutput($output));
    }
}
