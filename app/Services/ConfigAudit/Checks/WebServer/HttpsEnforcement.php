<?php

namespace App\Services\ConfigAudit\Checks\WebServer;

use App\Services\ConfigAudit\Finding;
use App\Services\ConfigAudit\Reference;
use App\Services\ConfigAudit\ScanFacts;
use App\Services\PrivilegedCommandRunner;

/**
 * Every public site should have HTTPS, and its plain-HTTP twin should redirect to it.
 */
class HttpsEnforcement extends WebServerCheck
{
    public function reference(): array
    {
        return Reference::link('OWASP Transport Layer Security Cheat Sheet', 'https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html');
    }

    public function name(): string
    {
        return $this->label().' HTTPS Enforcement';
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

        $tlsNames = [];
        $plainVhosts = [];
        foreach ($this->vhosts($facts) as $vhost) {
            if (! empty($vhost['ssl'])) {
                array_push($tlsNames, ...$this->publicNames($vhost));
            } elseif ($this->publicNames($vhost) !== []) {
                $plainVhosts[] = $vhost;
            }
        }

        if ($tlsNames === [] && $plainVhosts === []) {
            return null;
        }

        $withoutTls = [];
        $notRedirected = [];
        foreach ($plainVhosts as $vhost) {
            foreach ($this->publicNames($vhost) as $name) {
                if (! in_array($name, $tlsNames, true)) {
                    $withoutTls[] = $name;
                } elseif (empty($vhost['redirects_to_https'])) {
                    $notRedirected[] = $name;
                }
            }
        }

        $plugin = $this->server === 'nginx' ? 'nginx' : 'apache';
        $package = $facts->isRhel() ? "dnf install -y certbot python3-certbot-{$plugin}" : "apt-get install -y certbot python3-certbot-{$plugin}";

        if ($withoutTls !== []) {
            $domains = array_values(array_unique($withoutTls));

            return $this->failed('warning', 10, 'Served over plain HTTP only: '.self::summarize($domains).'.', $this->recommendation(
                $this->server,
                'warning',
                "Enable HTTPS for Sites Served Over Plain HTTP ({$this->label()})",
                'These sites have no HTTPS virtual host, so logins, cookies and form data cross the network unencrypted and browsers mark them "Not secure": '.self::summarize($domains).'.',
                'HTTP only: '.self::summarize($domains, 3),
                "Let's Encrypt certificate + redirect to HTTPS",
                'Encrypts all traffic, protects session cookies and removes the "Not secure" browser warning.',
                "{$package}\ncertbot --{$plugin} --redirect -d ".implode(' -d ', array_map(PrivilegedCommandRunner::quote(...), array_slice($domains, 0, 10))),
            ));
        }

        if ($notRedirected !== []) {
            $domains = array_values(array_unique($notRedirected));

            return $this->failed('warning', 5, 'HTTP does not redirect to HTTPS for: '.self::summarize($domains).'.', $this->recommendation(
                $this->server,
                'warning',
                "Redirect HTTP to HTTPS ({$this->label()})",
                'These sites have a certificate, but their port-80 virtual host still serves content instead of redirecting, so visitors who type the bare domain stay on unencrypted HTTP: '.self::summarize($domains).'.',
                'HTTP serves content',
                $this->server === 'nginx' ? 'return 301 https://$host$request_uri;' : 'Redirect permanent / https://example.com/',
                'Ensures every visitor ends up on the encrypted site.',
                "certbot --{$plugin} --redirect -d ".implode(' -d ', array_map(PrivilegedCommandRunner::quote(...), array_slice($domains, 0, 10))),
            ));
        }

        return $this->passed('All public sites are served over HTTPS and HTTP redirects to it.');
    }
}
