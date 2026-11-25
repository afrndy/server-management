<?php

namespace App\Services\ConfigAudit\Checks\WebServer;

use App\Services\ConfigAudit\Finding;
use App\Services\ConfigAudit\Reference;
use App\Services\ConfigAudit\ScanFacts;

class SecurityHeaders extends WebServerCheck
{
    /**
     * Header => value used in the generated snippet.
     */
    protected const HEADERS = [
        'X-Content-Type-Options' => 'nosniff',
        'X-Frame-Options' => 'SAMEORIGIN',
        'Referrer-Policy' => 'strict-origin-when-cross-origin',
    ];

    protected const HSTS = 'max-age=31536000; includeSubDomains';

    public function reference(): array
    {
        return Reference::link('OWASP Secure Headers Project', 'https://owasp.org/www-project-secure-headers/');
    }

    public function name(): string
    {
        return $this->label().' Security Headers';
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

        $sites = $this->contentVhosts($facts);
        if ($sites === []) {
            return null;
        }

        $problems = [];
        $missingHeaders = [];
        foreach ($sites as $vhost) {
            $missing = $this->missingHeaders($vhost);
            if ($missing !== []) {
                $problems[] = $this->vhostLabel($vhost).' (missing '.implode(', ', $missing).')';
                array_push($missingHeaders, ...$missing);
            }
        }

        if ($problems === []) {
            return $this->passed('Every site sends the baseline security headers.');
        }

        return $this->failed('warning', 10, 'Security headers missing on: '.self::summarize($problems, 3).'.', $this->recommendation(
            $this->server,
            'warning',
            "Add HTTP Security Headers in {$this->label()}",
            'Browsers rely on these response headers to block clickjacking, MIME sniffing and protocol downgrades. Missing on: '.self::summarize($problems, 3).'.',
            'Missing: '.implode(', ', array_unique($missingHeaders)),
            'X-Content-Type-Options, X-Frame-Options, Referrer-Policy (+ Strict-Transport-Security on HTTPS)',
            'Blocks clickjacking and MIME-type attacks and keeps browsers on HTTPS; raises the grade of external security scanners.',
            $this->fixCommand($facts),
        ));
    }

    /**
     * @return array<int, string>
     */
    protected function missingHeaders(array $vhost): array
    {
        $present = array_map('strtolower', (array) ($vhost['headers'] ?? []));
        $missing = [];

        if (! in_array('x-content-type-options', $present, true)) {
            $missing[] = 'X-Content-Type-Options';
        }
        if (! in_array('x-frame-options', $present, true) && ! in_array('content-security-policy', $present, true)) {
            $missing[] = 'X-Frame-Options';
        }
        if (! empty($vhost['ssl']) && ! in_array('strict-transport-security', $present, true)) {
            $missing[] = 'Strict-Transport-Security';
        }

        return $missing;
    }

    protected function fixCommand(ScanFacts $facts): string
    {
        if ($this->server === 'nginx') {
            $lines = [];
            foreach (self::HEADERS as $header => $value) {
                $lines[] = "add_header {$header} \"{$value}\" always;";
            }
            $lines[] = 'add_header Strict-Transport-Security "'.self::HSTS.'" always;';
            $files = array_unique(array_column($this->contentVhosts($facts), 'file'));

            return "mkdir -p /etc/nginx/snippets && printf '%s\\n' ".implode(' ', array_map(fn (string $line): string => "'{$line}'", $lines))." > /etc/nginx/snippets/security-headers.conf\n"
                ."# Then add this line inside each server { } block (add_header in a server block replaces the inherited ones) of:\n# "
                .implode("\n# ", $files)."\n#     include snippets/security-headers.conf;\n"
                .'# Only keep Strict-Transport-Security once every subdomain is served over HTTPS.'."\n"
                .$facts->reloadCommand('nginx');
        }

        $file = $facts->isRhel() ? '/etc/httpd/conf.d/zz-security-headers.conf' : '/etc/apache2/conf-available/zz-security-headers.conf';
        $lines = ['<IfModule mod_headers.c>'];
        foreach (self::HEADERS as $header => $value) {
            $lines[] = "    Header always set {$header} \"{$value}\"";
        }
        $lines[] = '    Header always set Strict-Transport-Security "'.self::HSTS.'" "expr=%{HTTPS} == \'on\'"';
        $lines[] = '</IfModule>';

        return "cat > {$file} <<'EOF'\n".implode("\n", $lines)."\nEOF\n"
            .($facts->isRhel() ? '' : 'a2enmod -q headers && a2enconf -q zz-security-headers && ')
            .$facts->reloadCommand('apache');
    }
}
