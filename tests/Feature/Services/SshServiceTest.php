<?php

namespace Tests\Feature\Services;

use App\Exceptions\CommandTimedOutException;
use App\Exceptions\HostKeyMismatchException;
use App\Models\Server;
use App\Services\PrivilegedCommandRunner;
use App\Services\SshService;
use Mockery;
use Mockery\Adapter\Phpunit\MockeryPHPUnitIntegration;
use phpseclib4\Net\SSH2;
use ReflectionProperty;
use Tests\TestCase;

class SshServiceTest extends TestCase
{
    use MockeryPHPUnitIntegration;

    /**
     * Throwaway key generated with `ssh-keygen -t ed25519`; fingerprint from `ssh-keygen -lf`.
     */
    protected const PUBLIC_HOST_KEY = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDCNFx4qVUV33JxIoMbbR+UTPwpCwr+M5InfalVXZFXg';

    protected const OPENSSH_FINGERPRINT = 'SHA256:ScOBFop7b0jhxrZlHtgSuD4Yfq3reptmlW+XsORxiyU';

    public function test_fingerprint_matches_openssh_output(): void
    {
        $this->assertSame(
            ['algorithm' => 'ssh-ed25519', 'fingerprint' => self::OPENSSH_FINGERPRINT],
            SshService::fingerprint(self::PUBLIC_HOST_KEY)
        );
    }

    public function test_unknown_host_key_is_accepted_on_first_use(): void
    {
        $server = new Server(['ip_address' => '10.0.0.5', 'ssh_port' => 22]);

        $hostKey = app(SshService::class)->checkHostKey($server, self::PUBLIC_HOST_KEY);

        $this->assertSame(self::OPENSSH_FINGERPRINT, $hostKey['fingerprint']);
    }

    public function test_unreachable_host_gives_one_generic_message_without_socket_details(): void
    {
        // Port 1 on this machine: refused at once, no network needed.
        $result = app(SshService::class)->testCredentials([
            'ip_address' => '127.0.0.1', 'ssh_port' => 1, 'ssh_username' => 'deploy', 'auth_type' => 'password', 'ssh_password' => 'x',
        ]);

        $this->assertFalse($result['success']);
        $this->assertStringStartsWith('Could not open an SSH session with 127.0.0.1:1.', $result['message']);
        $this->assertStringNotContainsString('Error ', $result['message'], 'The errno/errstr would reveal whether the port is open.');
    }

    public function test_matching_trusted_host_key_is_accepted(): void
    {
        $server = new Server(['ip_address' => '10.0.0.5', 'ssh_port' => 22, 'ssh_host_key_fingerprint' => self::OPENSSH_FINGERPRINT]);

        $hostKey = app(SshService::class)->checkHostKey($server, self::PUBLIC_HOST_KEY);

        $this->assertSame(self::OPENSSH_FINGERPRINT, $hostKey['fingerprint']);
    }

    /**
     * A service whose SSH session is the given fake, as if connect() had succeeded.
     */
    protected function connectedServiceWith(SSH2 $ssh, ?PrivilegedCommandRunner $runner = null, string $privilegeMethod = 'none'): SshService
    {
        $ssh->shouldReceive('disconnect')->zeroOrMoreTimes(); // the service disconnects when it is destroyed
        $service = new SshService($runner ?? new PrivilegedCommandRunner);
        $set = function (string $property, mixed $value) use ($service): void {
            $reflection = new ReflectionProperty(SshService::class, $property);
            $reflection->setValue($service, $value);
        };
        $set('ssh', $ssh);
        $set('server', new Server(['ip_address' => '10.0.0.5', 'ssh_port' => 22]));
        $set('privilege', ['method' => $privilegeMethod, 'user' => 'budi', 'password' => null, 'message' => null, 'failed' => false]);

        return $service;
    }

    public function test_command_that_times_out_is_refused_and_its_channel_is_closed(): void
    {
        $this->freezeSecond();
        $ssh = Mockery::mock(SSH2::class);
        $ssh->shouldReceive('exec')->once()->andReturnUsing(function (): string {
            $this->travel(SshService::COMMAND_TIMEOUT_SECONDS)->seconds();

            return 'partial output';
        });
        $ssh->shouldReceive('isTimeout')->andReturn(true);
        $ssh->shouldReceive('reset')->once()->with(SSH2::CHANNEL_EXEC);

        try {
            $this->connectedServiceWith($ssh)->execute("dnf -q updateinfo list --security\nsecond line");
            $this->fail('A timed out command must not return its partial output.');
        } catch (CommandTimedOutException $e) {
            $this->assertSame('A command on the server did not finish within 120 seconds and was stopped: dnf -q updateinfo list --security', $e->getMessage());
        }
    }

    public function test_fast_command_is_not_mistaken_for_a_timeout(): void
    {
        $ssh = Mockery::mock(SSH2::class);
        $ssh->shouldReceive('exec')->once()->andReturn("  nginx version: nginx/1.24.0\n");
        $ssh->shouldReceive('isTimeout')->andReturn(true); // flag left over from an earlier read
        $ssh->shouldNotReceive('reset');

        $this->assertSame('nginx version: nginx/1.24.0', $this->connectedServiceWith($ssh)->execute('nginx -v'));
    }

    public function test_privileged_command_cut_off_by_the_timeout_is_refused(): void
    {
        $this->freezeSecond();
        $ssh = Mockery::mock(SSH2::class);
        $ssh->shouldReceive('isTimeout')->andReturn(true);
        $runner = Mockery::mock(PrivilegedCommandRunner::class);
        $runner->shouldReceive('run')->once()->andReturnUsing(function (): array {
            $this->travel(SshService::COMMAND_TIMEOUT_SECONDS)->seconds();

            return ['output' => '', 'authenticated' => true];
        });

        $this->expectException(CommandTimedOutException::class);

        $this->connectedServiceWith($ssh, $runner, 'sudo')->executePrivileged('dnf -q updateinfo list --security | grep -c .');
    }

    public function test_privileged_command_that_finishes_returns_its_output(): void
    {
        $ssh = Mockery::mock(SSH2::class);
        $ssh->shouldReceive('isTimeout')->andReturn(false);
        $runner = Mockery::mock(PrivilegedCommandRunner::class);
        $runner->shouldReceive('run')->once()->andReturn(['output' => '3', 'authenticated' => true]);

        $this->assertSame('3', $this->connectedServiceWith($ssh, $runner, 'sudo')->executePrivileged('echo 3'));
    }

    public function test_changed_host_key_is_rejected_before_login(): void
    {
        $server = new Server(['ip_address' => '10.0.0.5', 'ssh_port' => 22, 'ssh_host_key_fingerprint' => 'SHA256:somethingElseEntirely']);

        $this->expectException(HostKeyMismatchException::class);
        $this->expectExceptionMessage('SSH host key for 10.0.0.5:22 has CHANGED');

        app(SshService::class)->checkHostKey($server, self::PUBLIC_HOST_KEY);
    }
}
