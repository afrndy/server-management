<?php

namespace App\Services\ConfigAudit\Checks\Nginx;

use App\Services\ConfigAudit\ConfigCheck;
use App\Services\ConfigAudit\Finding;
use App\Services\ConfigAudit\Reference;
use App\Services\ConfigAudit\ScanFacts;

class ServerTokens extends ConfigCheck
{
    public function reference(): array
    {
        return Reference::link('Nginx docs: server_tokens', 'https://nginx.org/en/docs/http/ngx_http_core_module.html#server_tokens');
    }

    public function name(): string
    {
        return 'Nginx Version Disclosure';
    }

    public function pillar(): string
    {
        return 'security';
    }

    public function evaluate(ScanFacts $facts): ?Finding
    {
        if (! $facts->hasFullConfig('nginx')) {
            return null;
        }

        $tokens = (string) ($facts->nginx['server_tokens'] ?? 'on');
        if ($tokens === 'off') {
            return $this->passed('server_tokens is off: the Nginx version is hidden.');
        }

        return $this->failed('warning', 5, "server_tokens is {$tokens}: the exact Nginx version is sent in headers and error pages.", $this->recommendation(
            'nginx',
            'warning',
            'Hide the Nginx Version (server_tokens off)',
            'Nginx advertises its exact version in the Server header and on error pages, which lets scanners match the server against known CVEs.',
            "server_tokens {$tokens};",
            'server_tokens off;',
            'Removes free reconnaissance information for automated vulnerability scanners.',
            "grep -qE '^[[:space:]]*server_tokens' /etc/nginx/nginx.conf && sed -i -E 's/^([[:space:]]*)server_tokens[[:space:]]+[^;]+;/\\1server_tokens off;/' /etc/nginx/nginx.conf || echo 'server_tokens off;' > /etc/nginx/conf.d/server_tokens.conf; ".$facts->reloadCommand('nginx'),
        ));
    }
}
