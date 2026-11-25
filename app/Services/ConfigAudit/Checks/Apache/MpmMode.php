<?php

namespace App\Services\ConfigAudit\Checks\Apache;

use App\Services\ConfigAudit\ConfigCheck;
use App\Services\ConfigAudit\Finding;
use App\Services\ConfigAudit\Reference;
use App\Services\ConfigAudit\ScanFacts;

class MpmMode extends ConfigCheck
{
    public function reference(): array
    {
        return Reference::link('Apache docs: Multi-Processing Modules (MPMs)', 'https://httpd.apache.org/docs/2.4/mpm.html');
    }

    public function name(): string
    {
        return 'Apache MPM Mode';
    }

    public function pillar(): string
    {
        return 'performance';
    }

    public function evaluate(ScanFacts $facts): ?Finding
    {
        $mpm = $facts->apache['mpm_mode'] ?? 'unknown';

        if (empty($facts->apache['installed']) || ! in_array($mpm, ['prefork', 'event', 'worker'], true)) {
            return null;
        }
        if ($mpm !== 'prefork') {
            return $this->passed("Using the threaded mpm_{$mpm}.");
        }

        return $this->failed('critical', 15, 'Using legacy prefork MPM instead of event/worker.', $this->recommendation(
            'apache',
            'critical',
            'Migrate Apache MPM from Prefork to Event',
            'Apache is operating with MPM Prefork. This mode allocates an entire dedicated process per connection, heavily consuming RAM.',
            'mpm_prefork',
            'mpm_event + PHP-FPM',
            'Reduces memory usage by up to 60% and handles 5x more concurrent requests.',
            $facts->isRhel()
                ? "# mod_php needs prefork: install php-fpm first if PHP runs inside Apache.\nsed -i -e 's/^LoadModule mpm_prefork_module/#LoadModule mpm_prefork_module/' -e 's/^#\\s*LoadModule mpm_event_module/LoadModule mpm_event_module/' /etc/httpd/conf.modules.d/00-mpm.conf && httpd -t && systemctl restart httpd"
                : "# mod_php needs prefork: switch PHP to FPM first (apt-get install php-fpm; a2dismod php*; a2enconf php*-fpm).\na2dismod mpm_prefork && a2enmod mpm_event proxy_fcgi setenvif && systemctl restart apache2",
        ));
    }
}
