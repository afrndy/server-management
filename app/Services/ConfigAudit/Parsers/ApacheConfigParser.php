<?php

namespace App\Services\ConfigAudit\Parsers;

/**
 * Turns a dump of every file Apache loads into effective server-level settings
 * and one entry per <VirtualHost>.
 */
class ApacheConfigParser
{
    /**
     * Lists the files Apache really loads (DUMP_INCLUDES) and prints each one behind a marker.
     * Names are read line by line (no word splitting or globbing), and only regular files are printed.
     * Symlinks are followed on purpose: sites-enabled/ normally links to sites-available/.
     */
    public const COMMAND = 'b=$(command -v apache2ctl || command -v httpd || command -v apachectl); '
        .'[ -n "$b" ] && "$b" -t -D DUMP_INCLUDES 2>/dev/null | sed -n "s/^ *([^)]*) *//p" | '
        .'while IFS= read -r f; do [ -f "$f" ] || continue; echo "# configuration file $f:"; cat -- "$f" 2>&1; done';

    /**
     * Sections that do not limit the scope of the directives inside them.
     */
    protected const TRANSPARENT_SECTIONS = ['ifmodule', 'ifdefine', 'ifversion', 'iffile', 'ifdirective', 'ifsection', 'else', 'elseif'];

    protected const ALL_PROTOCOLS = ['TLSv1', 'TLSv1.1', 'TLSv1.2', 'TLSv1.3'];

    protected const WEAK_PROTOCOLS = ['SSLv2', 'SSLv3', 'TLSv1', 'TLSv1.1'];

    /**
     * @return array<string, mixed>|null null when the output holds no configuration dump
     */
    public function parse(string $dump): ?array
    {
        $files = ConfigDump::split($dump);
        if ($files === []) {
            return null;
        }

        $trees = [];
        foreach ($files as $path => $content) {
            $lines = $this->logicalLines($content);
            $position = 0;
            $trees[$path] = $this->parseSection($lines, $position, $path);
        }

        $mainFile = array_key_first($files);
        $serverRoot = trim($this->last($trees[$mainFile], 'serverroot') ?? dirname($mainFile), '"');
        $root = ConfigDump::inlineIncludes($trees[$mainFile], $trees, $serverRoot, ['include', 'includeoptional']);

        $serverLevel = $this->serverLevel($root);
        $globalHeaders = $this->headerNames($serverLevel);
        $globalProtocol = $this->last($serverLevel, 'sslprotocol');

        $vhosts = [];
        $directoryListing = [];
        foreach (ConfigDump::walk($root) as $entry) {
            $node = $entry['node'];
            if ($node['name'] === 'virtualhost' && $node['block'] !== null) {
                $vhosts[] = $this->describeVirtualHost($node, $globalHeaders, $globalProtocol);
            }
            if ($node['name'] === 'options' && array_intersect(array_map('strtolower', $node['args']), ['indexes', '+indexes']) !== []) {
                $directoryListing[] = $node['file'].' ('.$this->contextLabel($entry['parents']).')';
            }
        }

        return [
            'full_config_read' => true,
            'config_files' => count($files),
            'server_tokens' => strtolower($this->last($serverLevel, 'servertokens') ?? 'full'),
            'server_signature' => strtolower($this->last($serverLevel, 'serversignature') ?? 'off'),
            'trace_enable' => strtolower($this->last($serverLevel, 'traceenable') ?? 'on'),
            'timeout' => (int) ($this->last($serverLevel, 'timeout') ?? 60),
            'keep_alive' => strtolower($this->last($serverLevel, 'keepalive') ?? 'on') === 'on',
            'keep_alive_timeout' => (int) ($this->last($serverLevel, 'keepalivetimeout') ?? 5),
            'directory_listing' => array_values(array_unique($directoryListing)),
            'vhosts' => $vhosts,
        ];
    }

    /**
     * Protocols left enabled by an SSLProtocol value, or null when the directive is not set.
     *
     * @return array<int, string>|null
     */
    public static function enabledProtocols(?string $value): ?array
    {
        if ($value === null || trim($value) === '') {
            return null;
        }

        $canonical = ['sslv2' => 'SSLv2', 'sslv3' => 'SSLv3', 'tlsv1' => 'TLSv1', 'tlsv1.1' => 'TLSv1.1', 'tlsv1.2' => 'TLSv1.2', 'tlsv1.3' => 'TLSv1.3'];
        $enabled = [];

        foreach (preg_split('/\s+/', trim($value)) as $token) {
            $action = in_array($token[0], ['+', '-'], true) ? $token[0] : '+';
            $name = strtolower(ltrim($token, '+-'));
            $protocols = $name === 'all' ? self::ALL_PROTOCOLS : (isset($canonical[$name]) ? [$canonical[$name]] : []);

            $enabled = $action === '-'
                ? array_values(array_diff($enabled, $protocols))
                : array_values(array_unique([...$enabled, ...$protocols]));
        }

        return $enabled;
    }

    /**
     * @param  array<int, string>  $globalHeaders
     * @return array<string, mixed>
     */
    protected function describeVirtualHost(array $vhost, array $globalHeaders, ?string $globalProtocol): array
    {
        $level = $this->serverLevel($vhost['block']);

        $ports = [];
        foreach ($vhost['args'] as $address) {
            $ports[] = preg_match('/:(\d+)$/', $address, $m) ? (int) $m[1] : 80;
        }

        $names = [];
        foreach ($level as $node) {
            if ($node['name'] === 'servername' && isset($node['args'][0])) {
                $names[] = preg_replace('#^\w+://|:\d+$#', '', $node['args'][0]);
            }
            if ($node['name'] === 'serveralias') {
                array_push($names, ...$node['args']);
            }
        }

        $protocolValue = $this->last($level, 'sslprotocol') ?? $globalProtocol;
        $protocols = self::enabledProtocols($protocolValue);

        $redirectsToHttps = false;
        foreach (ConfigDump::walk($vhost['block']) as $entry) {
            $node = $entry['node'];
            if (in_array($node['name'], ['redirect', 'redirectmatch', 'redirectpermanent', 'rewriterule'], true)) {
                foreach ($node['args'] as $arg) {
                    if (str_starts_with(strtolower($arg), 'https://')) {
                        $redirectsToHttps = true;
                    }
                }
            }
        }

        $certificate = $this->last($level, 'sslcertificatefile');

        return [
            'names' => array_values(array_unique($names)),
            'ports' => array_values(array_unique($ports ?: [80])),
            'ssl' => strtolower($this->last($level, 'sslengine') ?? 'off') === 'on',
            'http2' => str_contains(strtolower($this->last($level, 'protocols') ?? ''), 'h2'),
            'tls_protocols' => $protocols,
            'tls_protocols_explicit' => $protocols !== null,
            'weak_tls_protocols' => array_values(array_intersect($protocols ?? [], self::WEAK_PROTOCOLS)),
            'headers' => array_values(array_unique([...$globalHeaders, ...$this->headerNames($level)])),
            'redirects_to_https' => $redirectsToHttps,
            'denies_hidden_files' => null,
            'certificates' => $certificate !== null && ! str_contains($certificate, '$') ? [$certificate] : [],
            'file' => $vhost['file'],
        ];
    }

    /**
     * Directives that apply at this level: the block itself plus transparent <IfModule>-style sections.
     *
     * @param  array<int, array>  $nodes
     * @return array<int, array>
     */
    protected function serverLevel(array $nodes): array
    {
        $result = [];
        foreach ($nodes as $node) {
            if ($node['block'] === null) {
                $result[] = $node;
            } elseif (in_array($node['name'], self::TRANSPARENT_SECTIONS, true)) {
                array_push($result, ...$this->serverLevel($node['block']));
            }
        }

        return $result;
    }

    /**
     * @param  array<int, array>  $nodes
     * @return array<int, string>
     */
    protected function headerNames(array $nodes): array
    {
        $headers = [];
        foreach ($nodes as $node) {
            if ($node['name'] !== 'header') {
                continue;
            }
            $args = array_map('strtolower', $node['args']);
            foreach ($args as $index => $arg) {
                if (in_array($arg, ['set', 'append', 'merge', 'add', 'setifempty'], true) && isset($args[$index + 1])) {
                    $headers[] = $args[$index + 1];

                    break;
                }
            }
        }

        return array_values(array_unique($headers));
    }

    /**
     * Value of the last occurrence of a directive (later directives win in Apache).
     *
     * @param  array<int, array>  $nodes
     */
    protected function last(array $nodes, string $name): ?string
    {
        $value = null;
        foreach ($nodes as $node) {
            if ($node['name'] === $name && $node['block'] === null) {
                $value = implode(' ', $node['args']);
            }
        }

        return $value;
    }

    /**
     * @param  array<int, array>  $parents
     */
    protected function contextLabel(array $parents): string
    {
        $scoped = array_filter($parents, fn (array $node): bool => ! in_array($node['name'], self::TRANSPARENT_SECTIONS, true));
        $labels = array_map(fn (array $node): string => '<'.$node['name'].' '.implode(' ', $node['args']).'>', $scoped);

        return implode(' > ', $labels) ?: 'server config';
    }

    /**
     * Content lines with continuations joined, comments and blank lines dropped.
     *
     * @return array<int, string>
     */
    protected function logicalLines(string $content): array
    {
        $content = preg_replace('/\\\\\R[ \t]*/', ' ', $content);

        return array_values(array_filter(
            array_map(fn (string $line): string => trim(str_replace("\t", ' ', $line)), preg_split('/\R/', $content)),
            fn (string $line): bool => $line !== '' && ! str_starts_with($line, '#')
        ));
    }

    /**
     * @param  array<int, string>  $lines
     * @return array<int, array{name: string, args: array<int, string>, block: array|null, file: string}>
     */
    protected function parseSection(array $lines, int &$position, string $file): array
    {
        $nodes = [];

        while ($position < count($lines)) {
            $line = $lines[$position++];

            if (preg_match('/^<\/\s*[\w:]+\s*>$/', $line)) {
                return $nodes;
            }
            if (preg_match('/^<\s*([\w:]+)\s*(.*?)\s*>$/', $line, $m)) {
                $nodes[] = ['name' => strtolower($m[1]), 'args' => $this->splitArgs($m[2]), 'block' => $this->parseSection($lines, $position, $file), 'file' => $file];

                continue;
            }

            $args = $this->splitArgs($line);
            $name = strtolower((string) array_shift($args));
            if ($name !== '') {
                $nodes[] = ['name' => $name, 'args' => $args, 'block' => null, 'file' => $file];
            }
        }

        return $nodes;
    }

    /**
     * @return array<int, string>
     */
    protected function splitArgs(string $text): array
    {
        preg_match_all('/"((?:[^"\\\\]|\\\\.)*)"|(\S+)/', $text, $matches, PREG_SET_ORDER);

        return array_map(fn (array $match): string => ($match[2] ?? '') !== '' ? $match[2] : $match[1], $matches);
    }
}
