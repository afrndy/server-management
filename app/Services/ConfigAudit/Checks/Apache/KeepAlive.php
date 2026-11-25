<?php

namespace App\Services\ConfigAudit\Checks\Apache;

use App\Services\ConfigAudit\ConfigCheck;
use App\Services\ConfigAudit\Finding;
use App\Services\ConfigAudit\Reference;
use App\Services\ConfigAudit\ScanFacts;

class KeepAlive extends ConfigCheck
{
    public function reference(): array
    {
        return Reference::link('Apache docs: KeepAlive', 'https://httpd.apache.org/docs/2.4/mod/core.html#keepalive');
    }

    public function name(): string
    {
        return 'Apache KeepAlive';
    }

    public function pillar(): string
    {
        return 'performance';
    }

    public function evaluate(ScanFacts $facts): ?Finding
    {
        if (! $facts->hasFullConfig('apache')) {
            return null;
        }

        $keepAliveTimeout = (int) ($facts->apache['keep_alive_timeout'] ?? 5);
        if (! empty($facts->apache['keep_alive'])) {
            return $this->passed("KeepAlive On (KeepAliveTimeout {$keepAliveTimeout}s).");
        }

        return $this->failed('warning', 5, 'KeepAlive is Off: every asset needs a new TCP/TLS handshake.', $this->recommendation(
            'apache',
            'warning',
            'Enable Apache KeepAlive',
            'With KeepAlive Off, browsers open a new connection (and TLS handshake) for every image, script and stylesheet.',
            'KeepAlive Off',
            'KeepAlive On; KeepAliveTimeout 5; MaxKeepAliveRequests 100',
            'Cuts page load latency noticeably, especially over HTTPS.',
            $facts->apacheDropInCommand(['KeepAlive' => 'On', 'KeepAliveTimeout' => '5', 'MaxKeepAliveRequests' => '100']),
        ));
    }
}
