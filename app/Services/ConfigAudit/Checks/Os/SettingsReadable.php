<?php

namespace App\Services\ConfigAudit\Checks\Os;

use App\Services\ConfigAudit\Finding;
use App\Services\ConfigAudit\ScanFacts;

/**
 * Reports once when root-only hardening data could not be read, so a missing value never looks like a pass.
 */
class SettingsReadable extends HardeningCheck
{
    public function name(): string
    {
        return 'CIS Root-Only Settings';
    }

    public function evaluate(ScanFacts $facts): ?Finding
    {
        if (! $facts->hasHardeningData()) {
            return null;
        }

        $unreadable = $this->fact($facts, 'sshd') === null || $this->fact($facts, 'empty_password_accounts') === null;

        return $unreadable
            ? $this->unverified('The effective sshd settings and /etc/shadow could not be read: requires root access (configure sudo/su in the server settings).')
            : null;
    }
}
