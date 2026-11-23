<?php

namespace Tests\Feature\Services;

use App\Exceptions\ScanCancelledException;
use App\Models\Server;
use App\Models\ServerLog;
use App\Models\ServerRecommendation;
use App\Models\ServerScan;
use App\Services\ServerScannerService;
use App\Services\ServerScoringService;
use App\Services\SshService;
use Illuminate\Foundation\Testing\LazilyRefreshDatabase;
use Mockery;
use Mockery\MockInterface;
use phpseclib4\Net\SSH2;
use Tests\TestCase;

class ServerScannerServiceTest extends TestCase
{
    use LazilyRefreshDatabase;

    /**
     * Replace the SSH transport (which would leave the process) with canned command output.
     *
     * With $hasRoot = false the session behaves like a plain user: root-only commands
     * answer with the real "permission denied" messages of ufw, grep and tail.
     */
    protected function fakeRemoteServer(bool $hasRoot = true, array $extraOutputs = []): void
    {
        $unprivileged = function (string $command) use ($extraOutputs): string {
            foreach ($extraOutputs as $needle => $output) {
                if (str_contains($command, $needle)) {
                    return $output instanceof \Closure ? $output($command) : $output;
                }
            }

            return match (true) {
                str_starts_with($command, 'cat /etc/os-release') => 'PRETTY_NAME="Ubuntu 24.04 LTS"',
                str_starts_with($command, 'free -m') => "               total        used        free\nMem:            8000        2000        6000\nSwap:           2048           0        2048",
                str_starts_with($command, 'df -kP') => "Filesystem     1024-blocks   Used Available Capacity Mounted on\n/dev/sda1         52428800 524288  51904512       1% /",
                str_contains($command, 'ufw status') => "ERROR: You need to be root to run this script\nnot_installed",
                str_contains($command, 'PermitRootLogin') => 'grep: /etc/ssh/sshd_config.d/50-cloud-init.conf: Permission denied',
                str_contains($command, '/var/log/nginx/*access*.log') => '203.0.113.7 - - [23/Nov/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 512',
                str_contains($command, '/var/log/auth.log') => "tail: cannot open '/var/log/auth.log' for reading: Permission denied\nnot_found",
                str_contains($command, 'not_found') => 'not_found',
                default => '',
            };
        };

        $asRoot = function (string $command) use ($unprivileged): string {
            return match (true) {
                str_contains($command, 'ufw status') => 'Status: active',
                str_contains($command, 'sshd -T') && ! str_contains($command, '@@sysctl') => "permitrootlogin no\npasswordauthentication no\nport 2222",
                str_contains($command, '/var/log/auth.log') => 'not_found',
                default => $unprivileged($command),
            };
        };

        $this->mock(SshService::class, function (MockInterface $mock) use ($hasRoot, $unprivileged, $asRoot): void {
            $mock->shouldReceive('connect')->andReturn(Mockery::mock(SSH2::class));
            $mock->shouldReceive('disconnect');
            $mock->shouldReceive('resolvePrivilege')->andReturn([
                'method' => $hasRoot ? 'sudo' : 'none',
                'user' => 'budi',
                'password' => null,
                'message' => $hasRoot ? null : "User 'budi' has no passwordless sudo.",
                'failed' => false,
            ]);
            $mock->shouldReceive('execute')->andReturnUsing($unprivileged);
            $mock->shouldReceive('executePrivileged')->andReturnUsing($hasRoot ? $asRoot : $unprivileged);
        });
    }

    public function test_rescanning_replaces_previous_log_snapshots_instead_of_accumulating(): void
    {
        $this->fakeRemoteServer();
        $server = Server::factory()->create();
        $otherServer = Server::factory()->create();
        ServerLog::create(['server_id' => $otherServer->id, 'log_type' => 'auth', 'file_path' => '/var/log/auth.log']);

        app(ServerScannerService::class)->scan($server);
        app(ServerScannerService::class)->scan($server);

        $this->assertSame(1, ServerLog::where('server_id', $server->id)->count());
        $this->assertSame(1, ServerLog::where('server_id', $otherServer->id)->count());
    }

    public function test_disk_size_is_converted_from_kilobyte_blocks_to_gigabytes(): void
    {
        $this->fakeRemoteServer();
        $server = Server::factory()->create();

        app(ServerScannerService::class)->scan($server);

        $server->refresh();
        $this->assertSame(50.0, $server->disk_total_gb);
        $this->assertSame(0.5, $server->disk_used_gb);
    }

    public function test_scan_with_root_access_reads_effective_ssh_config_and_firewall(): void
    {
        $this->fakeRemoteServer(hasRoot: true);
        $server = Server::factory()->create();

        $scan = app(ServerScannerService::class)->scan($server);

        $this->assertSame('sudo', $scan->privilege_method);
        $this->assertSame([], $scan->fresh()->incomplete_checks);
        $this->assertSame('no', $scan->ssh_config['permit_root_login']);
        $this->assertTrue($scan->security_config['firewall_active']);
        // Root login off, keys only, custom port, firewall on; only fail2ban missing (-15).
        $this->assertSame(85, $server->fresh()->security_score);
    }

    public function test_scan_without_root_marks_unreadable_checks_instead_of_failing_them(): void
    {
        $this->fakeRemoteServer(hasRoot: false);
        $server = Server::factory()->create(['ssh_port' => 22]);

        $scan = app(ServerScannerService::class)->scan($server)->fresh();

        $this->assertSame('none', $scan->privilege_method);
        $this->assertNull($scan->ssh_config['permit_root_login']);
        $this->assertNull($scan->security_config['firewall_active']);
        $this->assertEqualsCanonicalizing([
            'SSH configuration (sshd_config)',
            'Firewall status (UFW)',
            'SSH auth log (auth.log / secure)',
        ], $scan->incomplete_checks);
        // Only verifiable findings count: default port 22 (-10) and no fail2ban (-15).
        $this->assertSame(75, $server->fresh()->security_score);
        $this->assertFalse(
            ServerRecommendation::where('server_id', $server->id)->where('title', 'like', '%Firewall%')->exists(),
            'An unreadable firewall status must not produce an "enable firewall" recommendation.'
        );
        $this->assertFalse(ServerLog::where('server_id', $server->id)->where('log_type', 'auth')->exists());
    }

    public function test_scan_audits_full_nginx_and_php_fpm_configuration(): void
    {
        $this->freezeTime();
        $this->fakeRemoteServer(hasRoot: true, extraOutputs: [
            'nginx -v' => 'nginx version: nginx/1.24.0',
            'systemctl is-active nginx' => 'active',
            'nginx -t' => 'nginx: the configuration file /etc/nginx/nginx.conf syntax is ok',
            'nginx -T' => implode("\n", [
                '# configuration file /etc/nginx/nginx.conf:',
                'events { worker_connections 1024; }',
                'http { gzip on; include /etc/nginx/sites-enabled/*; }',
                '# configuration file /etc/nginx/sites-enabled/shop:',
                'server { listen 443 ssl; server_name shop.example.com; ssl_certificate /etc/letsencrypt/live/shop/fullchain.pem;',
                '  fastcgi_param DB_PASSWORD s3cret-value; }',
                'server { listen 80; server_name blog.example.com; }',
            ]),
            'openssl x509' => "@@cert /etc/letsencrypt/live/shop/fullchain.pem\nnotAfter=".now()->utc()->addDays(5)->format('M j H:i:s Y').' GMT',
            'php-fpm: maste[r]' => implode("\n", [
                '@@sapi fpm', 'PHP 8.3.6 (fpm-fcgi)', '@@ini', 'opcache.enable => On => On', 'expose_php => On => On',
                '@@pools', '[t] NOTICE: [www]', '[t] NOTICE: 	pm = static', '[t] NOTICE: 	pm.max_children = 5', '[t] NOTICE: 	pm.max_requests = 500',
                '@@processes', '5 256000', '@@saturation', '0',
            ]),
        ]);
        $server = Server::factory()->create();

        $scan = app(ServerScannerService::class)->scan($server)->fresh();

        $this->assertTrue($scan->nginx_config['full_config_read']);
        $this->assertCount(2, $scan->nginx_config['vhosts']);
        $this->assertSame(now()->addDays(5)->startOfSecond()->utc()->toIso8601String(), $scan->nginx_config['certificates'][0]['expires_at']);
        $this->assertSame('fpm', $scan->php_config['ini_source']);
        $this->assertSame('5', $scan->php_config['fpm']['pools'][0]['pm.max_children']);
        $this->assertSame([], $scan->incomplete_checks);
        $this->assertSame('recommendations', $server->fresh()->scan_step, 'The scan reports its stages up to the last one.');
        $this->assertStringNotContainsString('s3cret-value', json_encode([$scan->raw_output, $scan->nginx_config]), 'Configuration dumps must not be stored.');

        $titles = ServerRecommendation::where('server_id', $server->id)->pluck('title')->all();
        $this->assertContains('Renew TLS Certificate Before It Expires', $titles);
        $this->assertContains('Enable HTTPS for Sites Served Over Plain HTTP (Nginx)', $titles);
        $this->assertContains('Hide the Nginx Version (server_tokens off)', $titles);
        $this->assertContains('Hide the PHP Version (expose_php = Off)', $titles);
    }

    public function test_databases_are_not_scanned_when_database_scanning_is_off(): void
    {
        config(['monitoring.scan_databases' => false]);
        $this->fakeRemoteServer(hasRoot: true, extraOutputs: [
            '@@listen' => "@@mysql mysqld  Ver 8.0.36 for Linux\n@@mysql_active\nactive\n@@mysql_variables\nERROR 1045 (28000): Access denied\n",
            '/var/log/postgresql/' => 'FATAL:  sorry, too many clients already',
        ]);
        $server = Server::factory()->create();

        $scan = app(ServerScannerService::class)->scan($server)->fresh();

        $this->assertSame([], $scan->database_config);
        $this->assertNotContains('MySQL/MariaDB settings', $scan->incomplete_checks);
        $this->assertFalse(ServerLog::where('server_id', $server->id)->where('log_type', 'postgresql')->exists());
        $this->assertFalse(ServerRecommendation::where('server_id', $server->id)->where('category', 'database')->exists());
    }

    public function test_scan_audits_databases_and_never_stores_the_redis_password(): void
    {
        config(['monitoring.scan_databases' => true]);
        $this->fakeRemoteServer(hasRoot: true, extraOutputs: [
            '@@listen' => implode("\n", [
                '@@listen', '0.0.0.0:6379',
                '@@redis', 'Redis server v=7.0.15 sha=00000000:0',
                '@@redis_active', 'active',
                '@@redis_config', 'read', 'bind 0.0.0.0', 'protected-mode no', 'requirepass <set>',
            ]),
        ]);
        $server = Server::factory()->create();

        $scan = app(ServerScannerService::class)->scan($server)->fresh();

        $this->assertTrue($scan->database_config['redis']['installed']);
        $this->assertSame('public', $scan->database_config['exposure']['redis']);
        $this->assertFalse($scan->database_config['mysql']['installed']);
        $this->assertSame([], $scan->incomplete_checks);
        $this->assertContains('Redis Network Exposure', array_column($this->auditNames($scan), 'name'));
        $this->assertTrue(
            ServerRecommendation::where('server_id', $server->id)->where('category', 'database')->where('title', 'Restrict Redis to Localhost')->exists()
        );
    }

    public function test_scan_without_root_flags_unreadable_database_settings(): void
    {
        config(['monitoring.scan_databases' => true]);
        $this->fakeRemoteServer(hasRoot: false, extraOutputs: [
            '@@listen' => "@@mysql mysqld  Ver 8.0.36 for Linux\n@@mysql_active\nactive\n@@mysql_variables\nERROR 1045 (28000): Access denied\n@@mysql_anonymous\nERROR 1045 (28000): Access denied\n",
        ]);
        $server = Server::factory()->create();

        $scan = app(ServerScannerService::class)->scan($server)->fresh();

        $this->assertContains('MySQL/MariaDB settings', $scan->incomplete_checks);
        $this->assertNull($scan->database_config['mysql']['variables']);
    }

    public function test_scan_reads_php_fpm_log_and_recommends_a_fix_for_its_issues(): void
    {
        $this->fakeRemoteServer(hasRoot: true, extraOutputs: [
            '/var/log/php*-fpm.log' => '[23-Nov-2026 10:00:00] WARNING: [pool www] server reached pm.max_children setting (5), consider raising it',
        ]);
        $server = Server::factory()->create();

        app(ServerScannerService::class)->scan($server);

        $this->assertTrue(ServerLog::where('server_id', $server->id)->where('log_type', 'php_fpm')->exists());
        $titles = ServerRecommendation::where('server_id', $server->id)->where('category', 'log_issue')->pluck('title')->all();
        $this->assertContains('Log Alert: PHP-FPM Out of Workers (1x)', $titles);
    }

    public function test_database_log_lines_are_not_stored_raw_and_other_logs_are_redacted(): void
    {
        config(['monitoring.scan_databases' => true]);
        $this->fakeRemoteServer(hasRoot: true, extraOutputs: [
            '/var/log/postgresql/' => "ERROR:  role \"app\" already exists\nSTATEMENT:  CREATE ROLE app LOGIN PASSWORD 'S3cret!'",
            '/var/log/php*-fpm.log' => '[23-Nov-2026 10:00:00] WARNING: child said: mysql://app:x@db password=Hunter2 failed',
        ]);
        $server = Server::factory()->create();

        app(ServerScannerService::class)->scan($server);

        $postgres = ServerLog::where('server_id', $server->id)->where('log_type', 'postgresql')->firstOrFail();
        $this->assertStringNotContainsString('S3cret', $postgres->raw_tail);
        $fpm = ServerLog::where('server_id', $server->id)->where('log_type', 'php_fpm')->firstOrFail();
        $this->assertStringNotContainsString('Hunter2', $fpm->raw_tail);
        $this->assertStringContainsString('password=<redacted>', $fpm->raw_tail);
    }

    public function test_scan_stores_hardening_facts_and_recommends_fixes(): void
    {
        $this->fakeRemoteServer(hasRoot: true, extraOutputs: [
            '@@sysctl' => implode("\n", [
                '@@sysctl', 'kernel.randomize_va_space = 2',
                '@@sshd', 'permitemptypasswords yes', 'maxauthtries 4',
                '@@files', '640 root /etc/shadow',
                '@@uid0', '@@emptypw', 'read',
                '@@services', 'telnet.socket',
                '@@updates', 'enabled', '@@timesync', 'yes', '@@mac', 'apparmor', '@@auditd', 'active',
            ]),
        ]);
        $server = Server::factory()->create();

        $scan = app(ServerScannerService::class)->scan($server)->fresh();

        $this->assertSame(['telnet.socket'], $scan->hardening_config['risky_services']);
        $this->assertSame('yes', $scan->hardening_config['sshd']['permitemptypasswords']);
        $this->assertSame([], $scan->incomplete_checks);
        $titles = ServerRecommendation::where('server_id', $server->id)->where('category', 'hardening')->pluck('title')->all();
        $this->assertContains('Refuse Empty Passwords in SSH', $titles);
        $this->assertContains('Stop Unnecessary Network Services', $titles);
    }

    public function test_scan_without_root_flags_unreadable_hardening_settings(): void
    {
        $this->fakeRemoteServer(hasRoot: false, extraOutputs: [
            '@@sysctl' => "@@sysctl\nkernel.randomize_va_space = 2\n@@sshd\n@@files\n@@uid0\n@@emptypw\n@@services\n@@updates\nenabled\n@@timesync\nyes\n@@mac\napparmor\n@@auditd\nactive\n",
        ]);
        $server = Server::factory()->create();

        $scan = app(ServerScannerService::class)->scan($server)->fresh();

        $this->assertContains('OS hardening settings (sshd -T, /etc/shadow)', $scan->incomplete_checks);
        $this->assertNull($scan->hardening_config['sshd']);
        $this->assertNull($scan->hardening_config['empty_password_accounts']);
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    protected function auditNames(ServerScan $scan): array
    {
        $audit = app(ServerScoringService::class)->auditScan($scan);

        return [...$audit['security'], ...$audit['performance']];
    }

    public function test_cancel_request_stops_the_scan_at_the_next_stage_without_saving_anything(): void
    {
        $server = Server::factory()->create(['status' => 'online']);
        $this->fakeRemoteServer(hasRoot: true, extraOutputs: [
            // A user presses "Cancel" (from another request) while the services stage runs.
            'nginx -v' => function () use ($server): string {
                Server::query()->whereKey($server->id)->update(['scan_cancel_requested_at' => now()]);

                return '';
            },
        ]);

        try {
            app(ServerScannerService::class)->scan($server);
            $this->fail('The scan should have been cancelled.');
        } catch (ScanCancelledException $e) {
            $this->assertSame('security', $e->stage, 'The scan stops at the next stage boundary.');
        }

        $this->assertSame(0, ServerScan::where('server_id', $server->id)->count());
        $this->assertSame(0, ServerLog::where('server_id', $server->id)->count());
        $this->assertSame('online', $server->fresh()->status, 'A cancel is not a server error.');
        $this->assertSame('services', $server->fresh()->scan_step);
    }

    public function test_scan_without_root_marks_full_nginx_configuration_unverified(): void
    {
        $this->fakeRemoteServer(hasRoot: false, extraOutputs: [
            'nginx -v' => 'nginx version: nginx/1.24.0',
            'nginx -T' => 'nginx: [emerg] cannot load certificate key "/etc/ssl/private/shop.key": Permission denied',
            'nginx -t' => 'nginx: [emerg] cannot load certificate key "/etc/ssl/private/shop.key": Permission denied',
        ]);
        $server = Server::factory()->create();

        $scan = app(ServerScannerService::class)->scan($server)->fresh();

        $this->assertNull($scan->nginx_config['full_config_read']);
        $this->assertContains('Nginx full configuration (nginx -T)', $scan->incomplete_checks);
        $this->assertFalse(ServerRecommendation::where('server_id', $server->id)->where('title', 'like', '%HTTPS%')->exists());
    }
}
