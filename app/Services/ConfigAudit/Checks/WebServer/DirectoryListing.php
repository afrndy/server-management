<?php

namespace App\Services\ConfigAudit\Checks\WebServer;

use App\Services\ConfigAudit\Finding;
use App\Services\ConfigAudit\Reference;
use App\Services\ConfigAudit\ScanFacts;

class DirectoryListing extends WebServerCheck
{
    public function reference(): array
    {
        return $this->server === 'nginx'
            ? Reference::link('Nginx docs: autoindex', 'https://nginx.org/en/docs/http/ngx_http_autoindex_module.html')
            : Reference::link('Apache docs: Options (Indexes)', 'https://httpd.apache.org/docs/2.4/mod/core.html#options');
    }

    public function name(): string
    {
        return $this->label().' Directory Listing';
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

        $places = (array) ($facts->webServer($this->server)['directory_listing'] ?? []);
        if ($places === []) {
            return $this->passed('Directory listing is disabled.');
        }

        $files = array_unique(array_map(fn (string $place): string => strtok($place, ' '), $places));

        $fix = $this->server === 'nginx'
            ? "sed -i -E 's/^([[:space:]]*)autoindex[[:space:]]+on;/\\1autoindex off;/' ".self::shellWords($files).' && '.$facts->reloadCommand('nginx')
            : "# Remove \"Indexes\" from these Options lines (do not mix +/- and plain options):\ngrep -nE '^[[:space:]]*Options.*Indexes' ".self::shellWords($files)."\n"
                ."sed -i -E '/^[[:space:]]*Options/ s/[[:space:]]+\\+?Indexes\\b//' ".self::shellWords($files)."\n"
                ."sed -i -E 's/^([[:space:]]*)Options[[:space:]]*$/\\1Options None/' ".self::shellWords($files)."\n"
                .$facts->reloadCommand('apache');

        return $this->failed('warning', 10, 'Directory listing is enabled in: '.self::summarize($places, 3).'.', $this->recommendation(
            $this->server,
            'warning',
            "Disable Directory Listing in {$this->label()}",
            'Directories without an index file show their full file list, exposing backups, uploads and source files. Enabled in: '.self::summarize($places, 3).'.',
            $this->server === 'nginx' ? 'autoindex on;' : 'Options Indexes',
            $this->server === 'nginx' ? 'autoindex off;' : 'Options -Indexes (or Options None)',
            'Stops attackers from browsing and downloading files that were never meant to be public.',
            $fix,
        ));
    }
}
