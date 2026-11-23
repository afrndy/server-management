<?php

namespace App\Services\ConfigAudit\Parsers;

/**
 * Turns the output of `nginx -T` into effective settings and one entry per server block.
 */
class NginxConfigParser
{
    /**
     * Dumps every loaded file; needs root to read TLS keys during the embedded config test.
     */
    public const COMMAND = 'nginx -T 2>&1';

    protected const WEAK_PROTOCOLS = ['SSLv2', 'SSLv3', 'TLSv1', 'TLSv1.1'];

    /**
     * @return array<string, mixed>|null null when the output holds no configuration dump
     */
    public function parse(string $dump, string $version = ''): ?array
    {
        $files = ConfigDump::split($dump);
        if ($files === []) {
            return null;
        }

        $trees = [];
        foreach ($files as $path => $content) {
            $tokens = $this->tokenize($content);
            $position = 0;
            $trees[$path] = $this->parseBlock($tokens, $position, $path);
        }

        $mainFile = array_key_first($files);
        $root = ConfigDump::inlineIncludes($trees[$mainFile], $trees, dirname($mainFile), ['include']);

        $events = $this->firstBlock($root, 'events') ?? [];
        $http = $this->firstBlock($root, 'http') ?? [];
        $httpProtocols = $this->firstArgs($http, 'ssl_protocols');
        $httpHeaders = $this->headerNames($http);

        $vhosts = [];
        foreach ($http as $node) {
            if ($node['name'] === 'server' && $node['block'] !== null) {
                $vhosts[] = $this->describeServer($node, $httpProtocols, $httpHeaders, $version);
            }
        }

        $directoryListing = [];
        $hasFastcgiBuffers = false;
        foreach (ConfigDump::walk($http) as $entry) {
            $node = $entry['node'];
            if ($node['name'] === 'autoindex' && strtolower($node['args'][0] ?? '') === 'on') {
                $directoryListing[] = $node['file'].' ('.$this->contextLabel($entry['parents']).')';
            }
            if (str_starts_with($node['name'], 'fastcgi_buffer')) {
                $hasFastcgiBuffers = true;
            }
        }

        return [
            'full_config_read' => true,
            'config_files' => count($files),
            'worker_processes' => $this->firstArgs($root, 'worker_processes')[0] ?? '1',
            'worker_connections' => (int) ($this->firstArgs($events, 'worker_connections')[0] ?? 512),
            'gzip_enabled' => strtolower($this->firstArgs($http, 'gzip')[0] ?? 'off') === 'on',
            'keepalive_timeout' => (string) (int) ($this->firstArgs($http, 'keepalive_timeout')[0] ?? 75),
            'client_max_body_size' => $this->firstArgs($http, 'client_max_body_size')[0] ?? '1m',
            'has_fastcgi_buffers' => $hasFastcgiBuffers,
            'server_tokens' => strtolower($this->firstArgs($http, 'server_tokens')[0] ?? 'on'),
            'directory_listing' => array_values(array_unique($directoryListing)),
            'vhosts' => $vhosts,
        ];
    }

    /**
     * @param  array<int, string>|null  $httpProtocols
     * @param  array<int, string>  $httpHeaders
     * @return array<string, mixed>
     */
    protected function describeServer(array $server, ?array $httpProtocols, array $httpHeaders, string $version): array
    {
        $block = $server['block'];
        $ports = [];
        $ssl = strtolower($this->firstArgs($block, 'ssl')[0] ?? 'off') === 'on';
        $http2 = strtolower($this->firstArgs($block, 'http2')[0] ?? 'off') === 'on';

        foreach ($block as $node) {
            if ($node['name'] !== 'listen') {
                continue;
            }
            $address = $node['args'][0] ?? '80';
            $ports[] = preg_match('/(?:^|:)(\d+)$/', $address, $m) ? (int) $m[1] : 80;
            $flags = array_map('strtolower', array_slice($node['args'], 1));
            $ssl = $ssl || in_array('ssl', $flags, true);
            $http2 = $http2 || in_array('http2', $flags, true);
        }

        $names = [];
        foreach ($block as $node) {
            if ($node['name'] === 'server_name') {
                array_push($names, ...$node['args']);
            }
        }

        $serverProtocols = $this->firstArgs($block, 'ssl_protocols');
        $explicitProtocols = $serverProtocols ?? $httpProtocols;
        $protocols = $explicitProtocols ?? $this->defaultProtocols($version);

        // add_header is inherited from http only when the server block defines none of its own.
        $headers = $this->headerNames($block) ?: $httpHeaders;

        $certificates = [];
        $redirectsToHttps = false;
        $deniesHiddenFiles = false;
        $hasProxyPass = false;
        $servesLocalFiles = false;
        foreach (ConfigDump::walk($block) as $entry) {
            $node = $entry['node'];
            if ($node['name'] === 'proxy_pass') {
                $hasProxyPass = true;
            }
            if (in_array($node['name'], ['root', 'alias', 'fastcgi_pass'], true)) {
                $servesLocalFiles = true;
            }
            if ($node['name'] === 'ssl_certificate' && isset($node['args'][0]) && ! str_contains($node['args'][0], '$')) {
                $certificates[] = $node['args'][0];
            }
            if (($node['name'] === 'return' && str_starts_with(strtolower(end($node['args']) ?: ''), 'https://'))
                || ($node['name'] === 'rewrite' && str_starts_with(strtolower($node['args'][1] ?? ''), 'https://'))) {
                $redirectsToHttps = true;
            }
            if ($node['name'] === 'location' && $node['block'] !== null && str_contains(implode(' ', $node['args']), '/\.')) {
                foreach ($node['block'] as $child) {
                    if (($child['name'] === 'deny' && strtolower($child['args'][0] ?? '') === 'all')
                        || ($child['name'] === 'return' && in_array($child['args'][0] ?? '', ['403', '404'], true))) {
                        $deniesHiddenFiles = true;
                    }
                }
            }
        }

        return [
            'names' => array_values(array_unique($names)),
            'ports' => array_values(array_unique($ports ?: [80])),
            'ssl' => $ssl,
            'http2' => $http2,
            'tls_protocols' => $protocols,
            'tls_protocols_explicit' => $explicitProtocols !== null,
            'weak_tls_protocols' => array_values(array_intersect($protocols, self::WEAK_PROTOCOLS)),
            'headers' => $headers,
            'redirects_to_https' => $redirectsToHttps,
            'denies_hidden_files' => $deniesHiddenFiles,
            'proxy_only' => $hasProxyPass && ! $servesLocalFiles,
            'certificates' => array_values(array_unique($certificates)),
            'file' => $server['file'],
        ];
    }

    /**
     * nginx enables TLSv1/TLSv1.1 by default before 1.23.4.
     *
     * @return array<int, string>
     */
    protected function defaultProtocols(string $version): array
    {
        if (preg_match('/(\d+\.\d+\.\d+)/', $version, $m) && version_compare($m[1], '1.23.4', '<')) {
            return ['TLSv1', 'TLSv1.1', 'TLSv1.2', 'TLSv1.3'];
        }

        return ['TLSv1.2', 'TLSv1.3'];
    }

    /**
     * @param  array<int, array>  $nodes
     * @return array<int, string> lower-case header names set with add_header directly in this block
     */
    protected function headerNames(array $nodes): array
    {
        $headers = [];
        foreach ($nodes as $node) {
            if ($node['name'] === 'add_header' && isset($node['args'][0])) {
                $headers[] = strtolower($node['args'][0]);
            }
        }

        return array_values(array_unique($headers));
    }

    /**
     * @param  array<int, array>  $nodes
     * @return array<int, array>|null
     */
    protected function firstBlock(array $nodes, string $name): ?array
    {
        foreach ($nodes as $node) {
            if ($node['name'] === $name && $node['block'] !== null) {
                return $node['block'];
            }
        }

        return null;
    }

    /**
     * @param  array<int, array>  $nodes
     * @return array<int, string>|null
     */
    protected function firstArgs(array $nodes, string $name): ?array
    {
        foreach ($nodes as $node) {
            if ($node['name'] === $name && $node['block'] === null) {
                return $node['args'];
            }
        }

        return null;
    }

    /**
     * @param  array<int, array>  $parents
     */
    protected function contextLabel(array $parents): string
    {
        $labels = array_map(fn (array $node): string => trim($node['name'].' '.implode(' ', $node['args'])), $parents);

        return implode(' > ', $labels) ?: 'main';
    }

    /**
     * Split nginx syntax into words and the structural characters { } ;
     *
     * @return array<int, array{type: string, value?: string}>
     */
    protected function tokenize(string $text): array
    {
        $tokens = [];
        $length = strlen($text);
        $i = 0;

        while ($i < $length) {
            $char = $text[$i];

            if (ctype_space($char)) {
                $i++;

                continue;
            }
            if ($char === '#') {
                $newline = strpos($text, "\n", $i);
                $i = $newline === false ? $length : $newline + 1;

                continue;
            }
            if ($char === '{' || $char === '}' || $char === ';') {
                $tokens[] = ['type' => $char];
                $i++;

                continue;
            }

            $word = '';
            if ($char === '"' || $char === "'") {
                $i++;
                while ($i < $length && $text[$i] !== $char) {
                    if ($text[$i] === '\\' && $i + 1 < $length) {
                        $word .= $text[$i + 1];
                        $i += 2;

                        continue;
                    }
                    $word .= $text[$i++];
                }
                $i++;
            } else {
                while ($i < $length && ! ctype_space($text[$i]) && ! in_array($text[$i], ['{', '}', ';'], true)) {
                    if ($text[$i] === '$' && ($text[$i + 1] ?? '') === '{') {
                        $close = strpos($text, '}', $i);
                        $close = $close === false ? $length - 1 : $close;
                        $word .= substr($text, $i, $close - $i + 1);
                        $i = $close + 1;

                        continue;
                    }
                    if ($text[$i] === '\\' && $i + 1 < $length) {
                        $word .= $text[$i].$text[$i + 1];
                        $i += 2;

                        continue;
                    }
                    $word .= $text[$i++];
                }
            }
            $tokens[] = ['type' => 'word', 'value' => $word];
        }

        return $tokens;
    }

    /**
     * @param  array<int, array{type: string, value?: string}>  $tokens
     * @return array<int, array{name: string, args: array<int, string>, block: array|null, file: string}>
     */
    protected function parseBlock(array $tokens, int &$position, string $file): array
    {
        $nodes = [];
        $words = [];

        while ($position < count($tokens)) {
            $token = $tokens[$position++];

            if ($token['type'] === 'word') {
                $words[] = $token['value'];
            } elseif ($token['type'] === ';') {
                if ($words !== []) {
                    $nodes[] = ['name' => array_shift($words), 'args' => $words, 'block' => null, 'file' => $file];
                }
                $words = [];
            } elseif ($token['type'] === '{') {
                $name = array_shift($words) ?? '';
                $nodes[] = ['name' => $name, 'args' => $words, 'block' => $this->parseBlock($tokens, $position, $file), 'file' => $file];
                $words = [];
            } else {
                return $nodes;
            }
        }

        return $nodes;
    }
}
