<?php

namespace App\Services\ConfigAudit\Parsers;

use App\Services\PrivilegedCommandRunner;
use Carbon\Carbon;

/**
 * Reads expiry dates of the TLS certificates referenced by the web server configuration.
 */
class CertificateParser
{
    protected const MAX_CERTIFICATES = 50;

    /**
     * Paths come from the remote configuration, so only plain absolute paths are accepted.
     *
     * @param  array<int, string>  $paths
     * @return array<int, string>
     */
    public static function safePaths(array $paths): array
    {
        $safe = array_filter(array_unique($paths), fn (string $path): bool => (bool) preg_match('#^/[A-Za-z0-9._/@+-]+$#', $path));

        return array_slice(array_values($safe), 0, self::MAX_CERTIFICATES);
    }

    /**
     * @param  array<int, string>  $paths  already passed through safePaths()
     */
    public static function command(array $paths): string
    {
        $quoted = implode(' ', array_map(PrivilegedCommandRunner::quote(...), $paths));

        return "for f in {$quoted}; do echo \"@@cert \$f\"; openssl x509 -noout -enddate -subject -in \"\$f\" 2>&1; done";
    }

    /**
     * @return array<string, array{expires_at: string|null, subject: string|null}> keyed by path
     */
    public function parse(string $output): array
    {
        $certificates = [];
        $current = null;

        foreach (preg_split('/\R/', $output) as $line) {
            if (preg_match('/^@@cert (.+)$/', $line, $m)) {
                $current = trim($m[1]);
                $certificates[$current] = ['expires_at' => null, 'subject' => null];

                continue;
            }
            if ($current === null) {
                continue;
            }
            if (preg_match('/^notAfter=(.+)$/', $line, $m)) {
                try {
                    $certificates[$current]['expires_at'] = Carbon::parse(trim($m[1]))->utc()->toIso8601String();
                } catch (\Throwable) {
                    $certificates[$current]['expires_at'] = null;
                }
            }
            if (preg_match('/^subject\s*=\s*(.+)$/', $line, $m)) {
                $certificates[$current]['subject'] = trim($m[1]);
            }
        }

        return $certificates;
    }
}
