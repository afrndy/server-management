<?php

namespace App\Services\ConfigAudit\Checks\Php;

use App\Services\ConfigAudit\ConfigCheck;
use App\Services\ConfigAudit\Finding;
use App\Services\ConfigAudit\Reference;
use App\Services\ConfigAudit\ScanFacts;
use Carbon\Carbon;

class VersionSupport extends ConfigCheck
{
    /**
     * End of upstream security support per minor version (php.net/supported-versions).
     */
    public const SECURITY_SUPPORT_ENDS = [
        '7.4' => '2022-11-28',
        '8.0' => '2023-11-26',
        '8.1' => '2025-12-31',
        '8.2' => '2026-12-31',
        '8.3' => '2027-12-31',
        '8.4' => '2028-12-31',
        '8.5' => '2029-12-31',
    ];

    protected const WARN_DAYS_BEFORE_END = 180;

    public function reference(): array
    {
        return Reference::link('PHP supported versions', 'https://www.php.net/supported-versions.php');
    }

    public function name(): string
    {
        return 'PHP Version Support';
    }

    public function pillar(): string
    {
        return 'security';
    }

    public function evaluate(ScanFacts $facts): ?Finding
    {
        $minor = $facts->phpMinorVersion();
        if (empty($facts->php['installed']) || $minor === null) {
            return null;
        }

        $endsAt = self::SECURITY_SUPPORT_ENDS[$minor] ?? null;
        if ($endsAt === null && version_compare($minor, '7.4', '>')) {
            return $this->passed("PHP {$minor} is newer than the known support table.");
        }

        $end = Carbon::parse($endsAt ?? '2019-12-31')->endOfDay();
        $daysLeft = (int) floor(Carbon::now()->diffInDays($end, false));
        $endLabel = $end->format('j M Y');

        if ($daysLeft > self::WARN_DAYS_BEFORE_END) {
            return $this->passed("PHP {$minor} receives security fixes until {$endLabel}.");
        }

        $upgradeCommand = $facts->isRhel()
            ? "dnf module list php\n# dnf module reset php -y && dnf module enable php:8.3 -y && dnf distro-sync -y 'php*'"
            : "# Debian/Ubuntu: newer PHP comes from a newer OS release or the packages.sury.org / ppa:ondrej/php repository.\napt-cache policy php8.3-fpm";

        if ($daysLeft > 0) {
            return $this->advisory("PHP {$minor} security support ends on {$endLabel} ({$daysLeft} days).", $this->recommendation(
                'php',
                'info',
                "Plan the Upgrade of PHP {$minor} (Security Support Ends Soon)",
                "Upstream security support for PHP {$minor} ends on {$endLabel}. Plan and test the upgrade to a supported version before then.",
                "PHP {$facts->php['version']}",
                'PHP 8.3 or newer',
                'Avoids running an unpatched PHP runtime once upstream fixes stop.',
                $upgradeCommand,
            ));
        }

        return $this->failed('warning', 10, "PHP {$minor} reached end of upstream security support on {$endLabel}.", $this->recommendation(
            'php',
            'warning',
            "Upgrade PHP {$minor} (End of Life)",
            "PHP {$minor} no longer receives upstream security fixes (ended {$endLabel}). Distribution packages may still get backported patches, but frameworks and libraries are dropping support and new vulnerabilities stay open.",
            "PHP {$facts->php['version']}",
            'PHP 8.3 or newer',
            'Restores security patches and keeps the application compatible with maintained libraries.',
            $upgradeCommand,
        ));
    }
}
