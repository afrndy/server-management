<?php

namespace Tests\Feature\Services;

use App\Exceptions\HostKeyMismatchException;
use App\Models\Server;
use App\Services\SshService;
use Tests\TestCase;

class SshServiceTest extends TestCase
{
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

    public function test_matching_trusted_host_key_is_accepted(): void
    {
        $server = new Server(['ip_address' => '10.0.0.5', 'ssh_port' => 22, 'ssh_host_key_fingerprint' => self::OPENSSH_FINGERPRINT]);

        $hostKey = app(SshService::class)->checkHostKey($server, self::PUBLIC_HOST_KEY);

        $this->assertSame(self::OPENSSH_FINGERPRINT, $hostKey['fingerprint']);
    }

    public function test_changed_host_key_is_rejected_before_login(): void
    {
        $server = new Server(['ip_address' => '10.0.0.5', 'ssh_port' => 22, 'ssh_host_key_fingerprint' => 'SHA256:somethingElseEntirely']);

        $this->expectException(HostKeyMismatchException::class);
        $this->expectExceptionMessage('SSH host key for 10.0.0.5:22 has CHANGED');

        app(SshService::class)->checkHostKey($server, self::PUBLIC_HOST_KEY);
    }
}
