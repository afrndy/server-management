<?php

namespace App\Services\ConfigAudit\Parsers;

/**
 * Reads the PHP settings that web requests really get: php.ini as loaded by PHP-FPM
 * (falling back to the CLI), the effective FPM pools, worker memory and saturation.
 */
class PhpRuntimeParser
{
    /**
     * php.ini keys kept from `php -i`; everything else is dropped so no secrets are stored.
     */
    public const INI_KEYS = [
        'memory_limit', 'max_execution_time', 'max_input_time', 'upload_max_filesize', 'post_max_size',
        'expose_php', 'display_errors', 'display_startup_errors', 'log_errors', 'allow_url_fopen', 'allow_url_include',
        'disable_functions', 'open_basedir', 'session.cookie_httponly', 'session.cookie_secure', 'session.use_strict_mode',
        'session.cookie_samesite', 'opcache.enable', 'opcache.memory_consumption', 'opcache.max_accelerated_files',
        'opcache.interned_strings_buffer', 'opcache.validate_timestamps', 'realpath_cache_size', 'date.timezone',
    ];

    /**
     * Pool settings kept from `php-fpm -tt` (env[...] values are never kept: they often hold secrets).
     */
    protected const POOL_KEYS = [
        'listen', 'pm', 'pm.max_children', 'pm.start_servers', 'pm.min_spare_servers', 'pm.max_spare_servers',
        'pm.max_requests', 'pm.process_idle_timeout', 'request_terminate_timeout', 'request_slowlog_timeout', 'user',
    ];

    public static function command(): string
    {
        $keys = implode('|', array_map(fn (string $key): string => str_replace('.', '[.]', $key), self::INI_KEYS));

        // "maste[r]" keeps pgrep from matching this very shell, whose command line contains the pattern.
        // The binary found here is run as root, and any user can name a process "php-fpm: master":
        // only a root-owned process counts, a deleted executable is not trusted, and the file and its
        // directory must be root-owned and not group/world-writable. Otherwise the fixed list below is used.
        return implode("\n", [
            'p=$(pgrep -u root -o -f "php-fpm: maste[r]" 2>/dev/null); b=""',
            '[ -n "$p" ] && b=$(readlink -f /proc/$p/exe 2>/dev/null)',
            'case "$b" in *" (deleted)") b="" ;; esac',
            '[ -n "$b" ] && [ -n "$(find "$b" "${b%/*}" -maxdepth 0 \( ! -user root -o -perm /022 \) 2>/dev/null)" ] && b=""',
            '[ -z "$b" ] && b=$(ls -1 /usr/sbin/php-fpm* /usr/sbin/php*-fpm 2>/dev/null | sort -V | tail -n 1)',
            'case "$b" in */php-fpm*|*/php*-fpm) ;; *) b="" ;; esac',
            'if [ -n "$b" ]; then',
            '  echo "@@sapi fpm"; "$b" -v 2>/dev/null | head -n 1',
            "  echo \"@@ini\"; \"\$b\" -i 2>/dev/null | grep -E \"^({$keys}) => \"",
            '  echo "@@pools"; "$b" -tt 2>&1 | grep "NOTICE:"',
            'elif command -v php >/dev/null 2>&1; then',
            '  echo "@@sapi cli"; php -v 2>/dev/null | head -n 1',
            "  echo \"@@ini\"; php -i 2>/dev/null | grep -E \"^({$keys}) => \"",
            'fi',
            'echo "@@processes"; ps -eo rss=,args= 2>/dev/null | grep "php-fpm: pool" | grep -v grep | awk \'{s+=$1;n++} END {print n+0, s+0}\'',
            'echo "@@saturation"; cat /var/log/php*-fpm.log /var/log/php-fpm/error.log 2>/dev/null | grep -c "reached pm.max_children"',
        ]);
    }

    /**
     * @return array<string, mixed>
     */
    public function parse(string $output): array
    {
        $sections = $this->sections($output);

        if (! isset($sections['sapi'])) {
            return ['installed' => false, 'version' => 'Not Installed'];
        }

        $source = $sections['sapi']['argument'] === 'cli' ? 'cli' : 'fpm';
        $version = preg_match('/PHP\s+(\d+\.\d+(?:\.\d+)?)/i', $sections['sapi']['body'], $m) ? $m[1] : 'Unknown';
        $ini = $this->parseIni($sections['ini']['body'] ?? '');

        [$processCount, $totalKb] = array_map('intval', preg_split('/\s+/', trim($sections['processes']['body'] ?? '0 0')) + [0, 0]);

        $fpm = null;
        if ($source === 'fpm') {
            $fpm = [
                'pools' => $this->parsePools($sections['pools']['body'] ?? ''),
                'process_count' => $processCount,
                'avg_process_mb' => $processCount > 0 ? round($totalKb / $processCount / 1024, 1) : null,
                'total_process_mb' => (int) round($totalKb / 1024),
                'max_children_reached' => (int) trim($sections['saturation']['body'] ?? '0'),
            ];
        }

        return [
            'installed' => true,
            'version' => $version,
            'ini_source' => $source,
            'ini' => $ini,
            'opcache_enabled' => self::isOn($ini['opcache.enable'] ?? 'Off'),
            'memory_limit' => $ini['memory_limit'] ?? '128M',
            'max_execution_time' => $ini['max_execution_time'] ?? '30',
            'upload_max_filesize' => $ini['upload_max_filesize'] ?? '2M',
            'fpm_active' => $processCount > 0,
            'fpm' => $fpm,
        ];
    }

    public static function isOn(?string $value): bool
    {
        return in_array(strtolower(trim((string) $value)), ['1', 'on', 'yes', 'true', 'stdout', 'stderr'], true);
    }

    /**
     * @return array<string, array{argument: string, body: string}>
     */
    protected function sections(string $output): array
    {
        $sections = [];
        $current = null;

        foreach (preg_split('/\R/', $output) as $line) {
            if (preg_match('/^@@(\w+)\s*(.*)$/', $line, $m)) {
                $current = $m[1];
                $sections[$current] = ['argument' => trim($m[2]), 'body' => ''];

                continue;
            }
            if ($current !== null) {
                $sections[$current]['body'] .= $line."\n";
            }
        }

        return $sections;
    }

    /**
     * `key => local value => master value` lines; the local value is the one in effect.
     *
     * @return array<string, string>
     */
    protected function parseIni(string $body): array
    {
        $ini = [];
        foreach (preg_split('/\R/', $body) as $line) {
            $parts = explode(' => ', $line);
            if (count($parts) >= 2 && in_array($parts[0], self::INI_KEYS, true)) {
                $ini[$parts[0]] = trim($parts[1]) === 'no value' ? '' : trim($parts[1]);
            }
        }

        return $ini;
    }

    /**
     * Pools from `php-fpm -tt`; null when the test could not run (no root access).
     *
     * @return array<int, array<string, string>>|null
     */
    protected function parsePools(string $body): ?array
    {
        $pools = [];
        $current = null;

        foreach (preg_split('/\R/', $body) as $line) {
            if (! preg_match('/NOTICE:\s?(.*)$/', $line, $m)) {
                continue;
            }
            $entry = trim($m[1]);

            if (preg_match('/^\[([^\]]+)\]$/', $entry, $section)) {
                $current = $section[1] === 'global' ? null : $section[1];
                if ($current !== null) {
                    $pools[$current] = ['name' => $current];
                }

                continue;
            }
            if ($current !== null && preg_match('/^([\w.]+)\s*=\s*(.*)$/', $entry, $pair) && in_array($pair[1], self::POOL_KEYS, true)) {
                $pools[$current][$pair[1]] = trim($pair[2]);
            }
        }

        return $pools === [] ? null : array_values($pools);
    }
}
