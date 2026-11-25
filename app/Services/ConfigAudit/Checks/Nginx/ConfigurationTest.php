<?php

namespace App\Services\ConfigAudit\Checks\Nginx;

use App\Services\ConfigAudit\ConfigCheck;
use App\Services\ConfigAudit\Finding;
use App\Services\ConfigAudit\Reference;
use App\Services\ConfigAudit\ScanFacts;

class ConfigurationTest extends ConfigCheck
{
    public function reference(): array
    {
        return Reference::link('Nginx docs: command-line parameters (nginx -t)', 'https://nginx.org/en/docs/switches.html');
    }

    public function name(): string
    {
        return 'Nginx Configuration Test';
    }

    public function pillar(): string
    {
        return 'performance';
    }

    public function evaluate(ScanFacts $facts): ?Finding
    {
        if (empty($facts->nginx['installed']) || ! array_key_exists('config_test_ok', $facts->nginx)) {
            return null;
        }

        return match ($facts->nginx['config_test_ok']) {
            null => $this->unverified(),
            true => $this->passed('nginx -t reports the configuration as valid.'),
            default => $this->failed('critical', 10, 'nginx -t reports configuration errors.', $this->recommendation(
                'nginx',
                'critical',
                'Fix Nginx Configuration Errors',
                'nginx -t fails. The running server keeps the last good configuration, but the next reload or restart (for example after a certificate renewal) will fail and take the sites down.',
                'nginx -t: failed',
                'nginx -t: syntax is ok',
                'Prevents an outage at the next reload, restart or reboot.',
                'nginx -t',
            )),
        };
    }
}
