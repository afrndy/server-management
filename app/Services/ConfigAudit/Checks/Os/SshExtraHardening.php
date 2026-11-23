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
                $this->dropInCommand($facts, ['PermitEmptyPasswords' => 'no']),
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
            $this->dropInCommand($facts, $options),
        ));
    }

    /**
     * Writes a drop-in that sorts first, so it wins over cloud-init and package defaults (sshd keeps the first value it sees).
     *
     * @param  array<string, string>  $directives
     */
    protected function dropInCommand(ScanFacts $facts, array $directives): string
    {
        $file = '/etc/ssh/sshd_config.d/00-server-hardening.conf';
        $commands = [
            'mkdir -p /etc/ssh/sshd_config.d',
            "(grep -qiE '^Include[[:space:]]+/etc/ssh/sshd_config.d' /etc/ssh/sshd_config || sed -i '1i Include /etc/ssh/sshd_config.d/*.conf' /etc/ssh/sshd_config)",
            "touch {$file}",
        ];
        foreach ($directives as $name => $value) {
            $commands[] = "sed -i '/^{$name}[[:space:]]/Id' {$file}";
            $commands[] = "echo '{$name} {$value}' >> {$file}";
        }
        $commands[] = $facts->sshReloadCommand();

        return implode(' && ', $commands);
    }
}
