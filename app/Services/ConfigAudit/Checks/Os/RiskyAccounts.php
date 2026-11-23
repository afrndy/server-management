<?php

namespace App\Services\ConfigAudit\Checks\Os;

use App\Services\ConfigAudit\Finding;
use App\Services\ConfigAudit\ScanFacts;
use App\Services\PrivilegedCommandRunner;

/**
 * Accounts without a password, and accounts other than root that have user id 0.
 */
class RiskyAccounts extends HardeningCheck
{
    public function name(): string
    {
        return 'CIS Risky Accounts';
    }

    public function evaluate(ScanFacts $facts): ?Finding
    {
        $uid0 = $this->fact($facts, 'extra_uid0');
        $empty = $this->fact($facts, 'empty_password_accounts');
        if (! is_array($uid0)) {
            return null;
        }

        if (is_array($empty) && $empty !== []) {
            $names = self::summarize($empty);

            return $this->failed('critical', 25, "Accounts without a password: {$names}.", $this->hardeningRecommendation(
                'critical',
                'Lock Accounts Without a Password',
                "These accounts have an empty password field in /etc/shadow: {$names}. Anyone can log in as them where the service allows it (console, su, and SSH if empty passwords are permitted).",
                count($empty).' account'.(count($empty) === 1 ? '' : 's').' with an empty password',
                'Every account has a password hash or is locked',
                'Removes logins that need no secret.',
                implode(' && ', array_map(fn (string $name): string => 'passwd -l '.PrivilegedCommandRunner::quote($name), $empty)),
            ));
        }

        if ($uid0 !== []) {
            $names = self::summarize($uid0);

            return $this->failed('critical', 20, "Accounts other than root with user id 0: {$names}.", $this->hardeningRecommendation(
                'critical',
                'Remove Extra Root-Level Accounts',
                "These accounts have user id 0, so they are root under another name: {$names}. A second root account is a common backdoor and is hard to notice.",
                implode(', ', $uid0).' (uid 0)',
                'Only root has uid 0',
                'Takes away hidden full-control accounts.',
                "awk -F: '(\$3==0 && \$1!=\"root\") {print \$1}' /etc/passwd\n# Review each account above, then remove it (userdel NAME) or give it a normal id (usermod -u NEWID NAME).",
            ));
        }

        return $empty === null
            ? null
            : $this->passed('Only root has user id 0 and every account has a password or is locked.');
    }
}
