<?php

namespace Tests\Unit\Rules;

use App\Rules\SshTarget;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

class SshTargetTest extends TestCase
{
    #[TestWith(['127.0.0.1'])]
    #[TestWith(['127.8.9.10'])]
    #[TestWith(['0.0.0.0'])]
    #[TestWith(['169.254.169.254'])]
    #[TestWith(['224.0.0.1'])]
    #[TestWith(['::1'])]
    #[TestWith(['::'])]
    #[TestWith(['fe80::1'])]
    #[TestWith(['ff02::1'])]
    #[TestWith(['::ffff:127.0.0.1'])]
    public function test_loopback_link_local_and_multicast_are_blocked(string $address): void
    {
        $this->assertTrue(SshTarget::isBlockedAddress($address));
    }

    #[TestWith(['10.0.0.5'])]
    #[TestWith(['172.20.20.2'])]
    #[TestWith(['192.168.70.10'])]
    #[TestWith(['203.0.113.7'])]
    #[TestWith(['2001:db8::1'])]
    public function test_lan_and_public_addresses_are_allowed(string $address): void
    {
        $this->assertFalse(SshTarget::isBlockedAddress($address));
    }

    #[TestWith(['mysql', false])]
    #[TestWith(['localhost', false])]
    #[TestWith(['api.localhost', false])]
    #[TestWith(['udp://10.0.0.5', false])]
    #[TestWith(['10.0.0.5', true])]
    #[TestWith(['[2001:db8::1]', true])]
    public function test_validation(string $host, bool $passes): void
    {
        $failed = false;
        (new SshTarget)->validate('ip_address', $host, function () use (&$failed): void {
            $failed = true;
        });

        $this->assertSame($passes, ! $failed);
    }
}
