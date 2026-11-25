<?php

namespace App\Services\ConfigAudit\Checks\WebServer;

use App\Services\ConfigAudit\Finding;
use App\Services\ConfigAudit\Reference;
use App\Services\ConfigAudit\ScanFacts;

/**
 * Reports once that the per-site checks were skipped because the full configuration could not be read.
 */
class FullConfiguration extends WebServerCheck
{
    public function reference(): array
    {
        return Reference::internal('the full web server configuration is needed to check each site');
    }

    public function name(): string
    {
        return $this->label().' Full Configuration';
    }

    public function pillar(): string
    {
        return 'security';
    }

    public function evaluate(ScanFacts $facts): ?Finding
    {
        $config = $facts->webServer($this->server);

        if (empty($config['installed']) || ! array_key_exists('full_config_read', $config) || $config['full_config_read'] !== null) {
            return null;
        }

        $tool = $this->server === 'nginx' ? 'nginx -T' : 'the Apache include dump';

        return $this->unverified("Could not read the full configuration with {$tool}. Per-site checks (TLS, headers, HTTPS, directory listing) were skipped: they need root access and a configuration that passes the syntax test.");
    }
}
