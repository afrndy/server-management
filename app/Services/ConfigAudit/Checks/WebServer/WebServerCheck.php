<?php

namespace App\Services\ConfigAudit\Checks\WebServer;

use App\Services\ConfigAudit\ConfigCheck;
use App\Services\ConfigAudit\ScanFacts;

/**
 * Base for rules that work the same on Nginx and Apache, using the shared vhost shape
 * produced by both parsers.
 */
abstract class WebServerCheck extends ConfigCheck
{
    /**
     * @param  'nginx'|'apache'  $server
     */
    public function __construct(protected string $server) {}

    protected function label(): string
    {
        return $this->server === 'nginx' ? 'Nginx' : 'Apache';
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    protected function vhosts(ScanFacts $facts): array
    {
        return array_values(array_filter((array) ($facts->webServer($this->server)['vhosts'] ?? []), 'is_array'));
    }

    /**
     * Vhosts that serve content, i.e. not plain-HTTP blocks whose only job is redirecting to HTTPS.
     *
     * @return array<int, array<string, mixed>>
     */
    protected function contentVhosts(ScanFacts $facts): array
    {
        return array_values(array_filter(
            $this->vhosts($facts),
            fn (array $vhost): bool => ! empty($vhost['ssl']) || empty($vhost['redirects_to_https'])
        ));
    }

    /**
     * Real host names of a vhost (catch-all, localhost and IP addresses excluded).
     *
     * @return array<int, string>
     */
    protected function publicNames(array $vhost): array
    {
        return array_values(array_filter((array) ($vhost['names'] ?? []), fn (string $name): bool => $name !== '_'
            && $name !== ''
            && ! str_contains($name, 'localhost')
            && ! str_starts_with($name, '~')
            && filter_var($name, FILTER_VALIDATE_IP) === false));
    }

    protected function vhostLabel(array $vhost): string
    {
        $name = ($vhost['names'] ?? [])[0] ?? null;
        $port = ($vhost['ports'] ?? [])[0] ?? null;

        return ($name && $name !== '_' ? $name : 'default server').($port ? ":{$port}" : '');
    }
}
