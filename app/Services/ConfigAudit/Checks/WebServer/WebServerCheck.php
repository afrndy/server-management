<?php

namespace App\Services\ConfigAudit\Checks\WebServer;

use App\Services\ConfigAudit\ConfigCheck;
use App\Services\ConfigAudit\ScanFacts;
use App\Services\PrivilegedCommandRunner;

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
     * A DNS host name, optionally with a leading wildcard label. Names come from the scanned
     * server's config and are put into fix commands, so anything else is not treated as a site.
     */
    public const HOST_NAME_PATTERN = '/^(\*\.)?[A-Za-z0-9](?:[A-Za-z0-9-]{0,62})(?:\.[A-Za-z0-9-]{1,63})*$/';

    /**
     * Real host names of a vhost (catch-all, localhost, IP addresses and non-DNS names excluded).
     *
     * @return array<int, string>
     */
    protected function publicNames(array $vhost): array
    {
        return array_values(array_filter((array) ($vhost['names'] ?? []), fn (string $name): bool => $name !== '_'
            && ! str_contains($name, 'localhost')
            && filter_var($name, FILTER_VALIDATE_IP) === false
            && preg_match(self::HOST_NAME_PATTERN, $name) === 1));
    }

    /**
     * @param  array<int, string>  $words
     */
    protected static function shellWords(array $words): string
    {
        return implode(' ', array_map(PrivilegedCommandRunner::quote(...), $words));
    }

    protected function vhostLabel(array $vhost): string
    {
        $name = ($vhost['names'] ?? [])[0] ?? null;
        $port = ($vhost['ports'] ?? [])[0] ?? null;

        return ($name && $name !== '_' ? $name : 'default server').($port ? ":{$port}" : '');
    }
}
