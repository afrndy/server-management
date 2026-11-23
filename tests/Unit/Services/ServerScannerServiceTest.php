<?php

namespace Tests\Unit\Services;

use App\Services\ServerScannerService;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

class ServerScannerServiceTest extends TestCase
{
    /**
     * @return array<string, array{string, string}>
     */
    public static function osReleaseSamples(): array
    {
        return [
            'Ubuntu 24.04' => ["NAME=\"Ubuntu\"\nID=ubuntu\nID_LIKE=debian\n", 'debian'],
            'Debian 12' => ["PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nID=debian\n", 'debian'],
            'Rocky Linux 9' => ["NAME=\"Rocky Linux\"\nID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\n", 'rhel'],
            'AlmaLinux 9' => ["NAME=\"AlmaLinux\"\nID=\"almalinux\"\nID_LIKE=\"rhel centos fedora\"\n", 'rhel'],
            'RHEL 9' => ["NAME=\"Red Hat Enterprise Linux\"\nID=\"rhel\"\nID_LIKE=\"fedora\"\n", 'rhel'],
            'Alpine' => ["NAME=\"Alpine Linux\"\nID=alpine\n", 'other'],
            'unreadable' => ['', 'other'],
        ];
    }

    #[DataProvider('osReleaseSamples')]
    public function test_detects_os_family_from_os_release(string $osRelease, string $expectedFamily): void
    {
        $this->assertSame($expectedFamily, ServerScannerService::detectOsFamily($osRelease));
    }
}
