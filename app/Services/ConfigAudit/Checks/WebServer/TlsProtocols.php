<?php

namespace App\Services\ConfigAudit\Checks\WebServer;

use App\Services\ConfigAudit\Finding;
use App\Services\ConfigAudit\Reference;
use App\Services\ConfigAudit\ScanFacts;

class TlsProtocols extends WebServerCheck
{
    public function reference(): array
    {
        return Reference::link('Mozilla SSL Configuration Generator (Server Side TLS)', 'https://ssl-config.mozilla.org/');
    }

    public function name(): string
    {
        return $this->label().' TLS Protocols';
    }

    public function pillar(): string
    {
        return 'security';
    }

    public function evaluate(ScanFacts $facts): ?Finding
    {
        if (! $facts->hasFullConfig($this->server)) {
            return null;
        }

        $tlsSites = array_filter($this->vhosts($facts), fn (array $vhost): bool => ! empty($vhost['ssl']));
        if ($tlsSites === []) {
            return null;
        }

        $weak = array_filter($tlsSites, fn (array $vhost): bool => ! empty($vhost['weak_tls_protocols']));
        if ($weak === []) {
            return $this->passed('HTTPS sites only allow TLS 1.2 and newer (or rely on the OS crypto policy).');
        }

        $protocols = array_unique(array_merge(...array_map(fn (array $vhost): array => $vhost['weak_tls_protocols'], array_values($weak))));
        $names = array_map($this->vhostLabel(...), $weak);
        $files = array_unique(array_column($weak, 'file'));
        $implicit = array_filter($weak, fn (array $vhost): bool => empty($vhost['tls_protocols_explicit'])) !== [];

        $fix = $this->server === 'nginx'
            ? "sed -i -E 's/^([[:space:]]*)ssl_protocols[[:space:]]+[^;]+;/\\1ssl_protocols TLSv1.2 TLSv1.3;/' /etc/nginx/nginx.conf ".self::shellWords($files)
                .($implicit ? "; grep -qE '^[[:space:]]*ssl_protocols' /etc/nginx/nginx.conf || sed -i -E 's/^([[:space:]]*)http[[:space:]]*\\{/&\\n\\1    ssl_protocols TLSv1.2 TLSv1.3;/' /etc/nginx/nginx.conf" : '')
                .' && '.$facts->reloadCommand('nginx')
            : "sed -i -E 's/^([[:space:]]*)SSLProtocol[[:space:]].*/\\1SSLProtocol -all +TLSv1.2 +TLSv1.3/I' ".self::shellWords($files).' && '.$facts->apacheDropInCommand(['SSLProtocol' => '-all +TLSv1.2 +TLSv1.3']);

        return $this->failed('warning', 10, implode('/', $protocols).' allowed on: '.self::summarize($names).'.', $this->recommendation(
            $this->server,
            'warning',
            "Disable Legacy TLS Protocols in {$this->label()}",
            'The configuration allows '.implode(', ', $protocols).' on '.self::summarize($names).'. These protocols are deprecated (RFC 8996), fail PCI DSS and are vulnerable to downgrade attacks. A modern OpenSSL may already refuse them, but the configuration should not ask for them.',
            implode(' ', $protocols).' enabled',
            $this->server === 'nginx' ? 'ssl_protocols TLSv1.2 TLSv1.3;' : 'SSLProtocol -all +TLSv1.2 +TLSv1.3',
            'Removes protocol downgrade attacks (BEAST, POODLE-style) and passes TLS compliance scans.',
            $fix,
        ));
    }
}
