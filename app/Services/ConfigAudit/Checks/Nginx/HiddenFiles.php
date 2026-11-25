<?php

namespace App\Services\ConfigAudit\Checks\Nginx;

use App\Services\ConfigAudit\Checks\WebServer\WebServerCheck;
use App\Services\ConfigAudit\Finding;
use App\Services\ConfigAudit\Reference;
use App\Services\ConfigAudit\ScanFacts;

/**
 * Sites should refuse dotfiles such as .env and .git, the most probed paths in access logs.
 */
class HiddenFiles extends WebServerCheck
{
    public function __construct()
    {
        parent::__construct('nginx');
    }

    public function reference(): array
    {
        return Reference::link('OWASP WSTG: Review Old Backup and Unreferenced Files for Sensitive Information', 'https://wstg.owasp.org/latest/');
    }

    public function name(): string
    {
        return 'Nginx Hidden File Protection';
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

        $sites = array_values(array_filter(
            $this->contentVhosts($facts),
            fn (array $vhost): bool => empty($vhost['proxy_only'])
        ));
        if ($sites === []) {
            return null;
        }

        $exposed = array_filter($sites, fn (array $vhost): bool => empty($vhost['denies_hidden_files']));
        if ($exposed === []) {
            return $this->passed('Every site denies access to hidden files (.env, .git).');
        }

        $names = array_map($this->vhostLabel(...), $exposed);
        $files = array_unique(array_column($exposed, 'file'));

        return $this->failed('warning', 5, 'No rule blocks hidden files on: '.self::summarize($names).'.', $this->recommendation(
            'nginx',
            'warning',
            'Block Access to Hidden Files (.env, .git) in Nginx',
            'These server blocks have no location rule denying dotfiles. If a .env, .git or .htpasswd file ends up inside the web root, Nginx serves it to anyone: '.self::summarize($names).'.',
            'No "location ~ /\\." deny rule',
            'location ~ /\.(?!well-known).* { deny all; }',
            'Stops leaks of credentials (.env) and source code (.git), which bots request thousands of times a day.',
            "mkdir -p /etc/nginx/snippets && printf 'location ~ /\\\\.(?!well-known).* {\\n    deny all;\\n}\\n' > /etc/nginx/snippets/deny-hidden.conf\n"
                ."# Then add this line inside each server { } block of:\n# ".implode("\n# ", $files)."\n#     include snippets/deny-hidden.conf;\n"
                .$facts->reloadCommand('nginx'),
        ));
    }
}
