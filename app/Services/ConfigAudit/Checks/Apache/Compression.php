<?php

namespace App\Services\ConfigAudit\Checks\Apache;

use App\Services\ConfigAudit\ConfigCheck;
use App\Services\ConfigAudit\Finding;
use App\Services\ConfigAudit\Reference;
use App\Services\ConfigAudit\ScanFacts;

class Compression extends ConfigCheck
{
    public function reference(): array
    {
        return Reference::link('Apache docs: mod_deflate', 'https://httpd.apache.org/docs/2.4/mod/mod_deflate.html');
    }

    public function name(): string
    {
        return 'Apache Compression';
    }

    public function pillar(): string
    {
        return 'performance';
    }

    public function evaluate(ScanFacts $facts): ?Finding
    {
        if (empty($facts->apache['installed'])) {
            return null;
        }

        // null = module list unreadable without root; don't judge unknown data.
        if (array_key_exists('mod_deflate', $facts->apache) && $facts->apache['mod_deflate'] === null) {
            return $this->unverified();
        }
        if (! empty($facts->apache['mod_deflate'])) {
            return $this->passed('mod_deflate is loaded.');
        }

        return $this->failed('warning', 10, 'mod_deflate module not active.', $this->recommendation(
            'apache',
            'critical',
            'Enable Apache mod_deflate (Gzip Compression)',
            'The mod_deflate compression module in Apache is disabled.',
            'mod_deflate Disabled',
            'mod_deflate Enabled',
            'Reduces HTML, CSS, and JS transfer sizes by up to 70%.',
            $facts->isRhel()
                ? "sed -i 's/^#\\s*LoadModule deflate_module/LoadModule deflate_module/' /etc/httpd/conf.modules.d/00-base.conf && httpd -t && systemctl restart httpd"
                : 'a2enmod deflate && systemctl restart apache2',
        ));
    }
}
