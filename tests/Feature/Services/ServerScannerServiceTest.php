<?php

namespace Tests\Feature\Services;

use App\Models\Server;
use App\Models\ServerLog;
use App\Models\ServerRecommendation;
use App\Services\ServerScannerService;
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
    protected function fakeRemoteServer(bool $hasRoot = true): void
    {
        $unprivileged = function (string $command): string {
            return match (true) {
                str_starts_with($command, 'cat /etc/os-release') => 'PRETTY_NAME="Ubuntu 24.04 LTS"',
                str_starts_with($command, 'free -m') => "               total        used        free\nMem:            8000        2000        6000\nSwap:           2048           0        2048",
                str_starts_with($command, 'df -kP') => "Filesystem     1024-blocks   Used Available Capacity Mounted on\n/dev/sda1         52428800 524288  51904512       1% /",
                str_contains($command, 'ufw status') => "ERROR: You need to be root to run this script\nnot_installed",
                str_contains($command, 'PermitRootLogin') => 'grep: /etc/ssh/sshd_config.d/50-cloud-init.conf: Permission denied',
                str_contains($command, '/var/log/nginx/access.log') => '203.0.113.7 - - [23/Nov/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 512',
                str_contains($command, '/var/log/auth.log') => "tail: cannot open '/var/log/auth.log' for reading: Permission denied\nnot_found",
                str_contains($command, 'not_found') => 'not_found',
                default => '',
            };
        };

        $asRoot = function (string $command) use ($unprivileged): string {
            return match (true) {
                str_contains($command, 'ufw status') => 'Status: active',
                str_contains($command, 'sshd -T') => "permitrootlogin no\npasswordauthentication no\nport 2222",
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
}
