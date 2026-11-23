<?php

namespace App\Services\ConfigAudit\Checks\Os;

use App\Services\ConfigAudit\Finding;
use App\Services\ConfigAudit\ScanFacts;

/**
 * sshd options beyond root login and passwords (those are scored with the SSH rules): empty passwords,
 * X11 forwarding and unlimited login attempts.
 */
class SshExtraHardening extends HardeningCheck
{
    public function name(): string
    {
        return 'CIS SSH Daemon Options';
    }

    public function evaluate(ScanFacts $facts): ?Finding
    {
        $sshd = $this->fact($facts, 'sshd');
        if (! is_array($sshd)) {
            return null;
        }

        if (($sshd['permitemptypasswords'] ?? 'no') === 'yes') {
            return $this->failed('critical', 20, 'SSH accepts accounts with an empty password (PermitEmptyPasswords yes).', $this->hardeningRecommendation(
                'critical',
                'Refuse Empty Passwords in SSH',
                'sshd lets accounts without a password log in. Anyone who knows or guesses such a user name gets a shell.',
                'PermitEmptyPasswords yes',
                'PermitEmptyPasswords no',
                'Closes a login path that needs no secret at all.',
                $facts->sshDropInCommand(['PermitEmptyPasswords' => 'no']),
            ));
        }

        $options = [];
        $current = [];
        if (($sshd['x11forwarding'] ?? 'no') === 'yes') {
            $options['X11Forwarding'] = 'no';
            $current[] = 'X11Forwarding yes';
        }
        if ((int) ($sshd['maxauthtries'] ?? 0) > 4) {
            $options['MaxAuthTries'] = '4';
            $current[] = 'MaxAuthTries '.(int) $sshd['maxauthtries'];
        }
        if ($options === []) {
            return $this->passed('SSH forbids empty passwords, X11 forwarding and unlimited login attempts.');
        }

        return $this->failed('warning', 5, 'SSH options weaker than the CIS Benchmark: '.implode(', ', $current).'.', $this->hardeningRecommendation(
            'warning',
            'Tighten SSH Daemon Options',
            'sshd allows more than the CIS Benchmark recommends: '.implode(', ', $current).'. X11 forwarding exposes the desktop of connecting users, and many login attempts per connection help password guessing.',
            implode(', ', $current),
            implode(', ', array_map(fn (string $key, string $value): string => "{$key} {$value}", array_keys($options), $options)),
            'Smaller attack surface on the one service that is open to the internet.',
            $facts->sshDropInCommand($options),
        ));
    }
}
