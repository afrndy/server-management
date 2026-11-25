<?php

namespace App\Services\ConfigAudit\Checks\Nginx;

use App\Services\ConfigAudit\ConfigCheck;
use App\Services\ConfigAudit\Finding;
use App\Services\ConfigAudit\Reference;
use App\Services\ConfigAudit\ScanFacts;

/**
 * Only relevant when Nginx hands requests to PHP-FPM.
 */
class FastcgiBuffers extends ConfigCheck
{
    public function reference(): array
    {
        return Reference::link('Nginx docs: fastcgi_buffers', 'https://nginx.org/en/docs/http/ngx_http_fastcgi_module.html#fastcgi_buffers');
    }

    public function name(): string
    {
        return 'Nginx FastCGI Buffers';
    }

    public function pillar(): string
    {
        return 'performance';
    }

    public function evaluate(ScanFacts $facts): ?Finding
    {
        if (empty($facts->nginx['installed']) || empty($facts->php['fpm_active']) || ! array_key_exists('has_fastcgi_buffers', $facts->nginx)) {
            return null;
        }

        if ($facts->nginx['has_fastcgi_buffers']) {
            return $this->passed('FastCGI buffers are tuned.');
        }

        return $this->advisory('Default FastCGI buffers (4k/8k) are used for PHP responses.', $this->recommendation(
            'nginx',
            'info',
            'Optimize FastCGI Buffers for PHP',
            'Default FastCGI buffers are too small for modern dynamic PHP applications, forcing Nginx to write response buffers to slow disk I/O.',
            'Default FastCGI buffers (4k/8k)',
            'fastcgi_buffer_size 128k; fastcgi_buffers 4 256k; fastcgi_busy_buffers_size 256k;',
            'Eliminates disk I/O bottlenecks and accelerates PHP to Nginx throughput.',
            "printf 'fastcgi_buffer_size 128k;\\nfastcgi_buffers 4 256k;\\nfastcgi_busy_buffers_size 256k;\\n' > /etc/nginx/conf.d/fastcgi_buffers.conf && ".$facts->reloadCommand('nginx'),
        ));
    }
}
