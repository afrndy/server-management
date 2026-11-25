<?php

namespace App\Services\ConfigAudit\Checks\Php;

use App\Services\ConfigAudit\ConfigCheck;
use App\Services\ConfigAudit\Finding;
use App\Services\ConfigAudit\Reference;
use App\Services\ConfigAudit\ScanFacts;

/**
 * Advisory only: many applications legitimately need some of these functions.
 */
class DangerousFunctions extends ConfigCheck
{
    protected const FUNCTIONS = ['exec', 'passthru', 'shell_exec', 'system', 'popen', 'pcntl_exec'];

    public function reference(): array
    {
        return Reference::link('OWASP PHP Configuration Cheat Sheet', Reference::OWASP_PHP_URL);
    }

    public function name(): string
    {
        return 'PHP Dangerous Functions';
    }

    public function pillar(): string
    {
        return 'security';
    }

    public function evaluate(ScanFacts $facts): ?Finding
    {
        $ini = (array) ($facts->php['ini'] ?? []);

        if (empty($facts->php['installed']) || $facts->phpIniSource() === 'cli' || ! array_key_exists('disable_functions', $ini)) {
            return null;
        }

        $disabled = array_map('trim', explode(',', strtolower((string) $ini['disable_functions'])));
        $allowed = array_values(array_diff(self::FUNCTIONS, $disabled));

        if ($allowed === []) {
            return $this->passed('Shell execution functions are disabled for web requests.');
        }

        return $this->advisory('Shell execution functions available to web requests: '.implode(', ', $allowed).'.', $this->recommendation(
            'php',
            'info',
            'Consider Disabling Shell Execution Functions for PHP-FPM',
            'Web requests can call '.implode(', ', $allowed).'. If an attacker finds a code-injection bug, these turn it into full shell access. Disable the ones your application does not use (check first: some libraries need proc_open or exec).',
            'disable_functions = '.($ini['disable_functions'] === '' ? '(empty)' : $ini['disable_functions']),
            'disable_functions = '.implode(',', self::FUNCTIONS),
            'Limits the damage of code-injection vulnerabilities.',
            "# Test the application afterwards; only the FPM php.ini is changed, CLI tools keep working.\n".$facts->phpIniSetCommand('disable_functions', implode(',', self::FUNCTIONS)),
        ));
    }
}
