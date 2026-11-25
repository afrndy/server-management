<?php

namespace App\Services\ConfigAudit\Checks\Nginx;

use App\Services\ConfigAudit\ConfigCheck;
use App\Services\ConfigAudit\Finding;
use App\Services\ConfigAudit\Reference;
use App\Services\ConfigAudit\ScanFacts;

class GzipCompression extends ConfigCheck
{
    public function reference(): array
    {
        return Reference::link('Nginx docs: ngx_http_gzip_module', 'https://nginx.org/en/docs/http/ngx_http_gzip_module.html');
    }

    public function name(): string
    {
        return 'Nginx Gzip Compression';
    }

    public function pillar(): string
    {
        return 'performance';
    }

    public function evaluate(ScanFacts $facts): ?Finding
    {
        if (empty($facts->nginx['installed'])) {
            return null;
        }

        if (! empty($facts->nginx['gzip_enabled'])) {
            return $this->passed('Active, compressing web content efficiently.');
        }

        return $this->failed('critical', 15, 'Gzip is disabled, slowing down payload transmission.', $this->recommendation(
            'nginx',
            'critical',
            'Enable Gzip Compression in Nginx',
            'Gzip compression is currently disabled in Nginx HTTP configuration. CSS, JS, and HTML assets are being served uncompressed.',
            'gzip off;',
            'gzip on; gzip_comp_level 5; gzip_types text/plain text/css application/json application/javascript;',
            'Saves up to 70% bandwidth and accelerates page loading speeds 2-3x.',
            "sed -i -E 's/^([[:space:]]*)gzip[[:space:]]+off;/\\1# gzip off;/' /etc/nginx/nginx.conf; "
                ."printf 'gzip on;\\ngzip_vary on;\\ngzip_proxied any;\\ngzip_comp_level 5;\\ngzip_min_length 256;\\ngzip_types text/plain text/css application/json application/javascript text/xml application/xml image/svg+xml;\\n' > /etc/nginx/conf.d/gzip.conf && "
                .$facts->reloadCommand('nginx'),
        ));
    }
}
