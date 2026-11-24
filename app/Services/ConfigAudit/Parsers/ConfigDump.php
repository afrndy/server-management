<?php

namespace App\Services\ConfigAudit\Parsers;

/**
 * Helpers shared by the web server parsers: splitting a multi-file dump
 * ("# configuration file /path:" markers, as printed by `nginx -T`) and
 * inlining include directives so the result reads as one effective tree.
 *
 * A node is: array{name: string, args: array<int, string>, block: array|null, file: string}
 */
class ConfigDump
{
    protected const MAX_INCLUDE_DEPTH = 10;

    /**
     * Characters a file path may have to be taken from a marker line. Marker lines are ordinary
     * comments to nginx/Apache, so any config author can forge one; the paths end up in root fix
     * commands, so anything that could carry shell syntax is refused (the line then stays content).
     */
    public const SAFE_PATH_PATTERN = '#^/[A-Za-z0-9._/@+-]+$#';

    /**
     * @return array<string, string> file path => content, in dump order
     */
    public static function split(string $dump): array
    {
        $files = [];
        $current = null;

        foreach (preg_split('/\R/', $dump) as $line) {
            if (preg_match('/^# configuration file (\/.+):$/', $line, $m) && preg_match(self::SAFE_PATH_PATTERN, $m[1])) {
                $current = $m[1];
                $files[$current] = '';

                continue;
            }
            if ($current !== null) {
                $files[$current] .= $line."\n";
            }
        }

        return $files;
    }

    /**
     * Replace include nodes with the parsed content of the files they match.
     *
     * @param  array<int, array>  $nodes
     * @param  array<string, array<int, array>>  $trees  parsed nodes per file path
     * @param  array<int, string>  $includeNames  lower-case directive names that include files
     * @return array<int, array>
     */
    public static function inlineIncludes(array $nodes, array $trees, string $baseDir, array $includeNames, int $depth = 0): array
    {
        $result = [];

        foreach ($nodes as $node) {
            if ($node['block'] === null && in_array(strtolower($node['name']), $includeNames, true) && isset($node['args'][0])) {
                if ($depth >= self::MAX_INCLUDE_DEPTH) {
                    continue;
                }
                foreach (self::matchFiles($node['args'][0], array_keys($trees), $baseDir) as $path) {
                    array_push($result, ...self::inlineIncludes($trees[$path], $trees, $baseDir, $includeNames, $depth + 1));
                }

                continue;
            }

            if ($node['block'] !== null) {
                $node['block'] = self::inlineIncludes($node['block'], $trees, $baseDir, $includeNames, $depth);
            }
            $result[] = $node;
        }

        return $result;
    }

    /**
     * Files of the dump matched by an include pattern (glob, plain file or directory), sorted like glob(3).
     *
     * @param  array<int, string>  $paths
     * @return array<int, string>
     */
    public static function matchFiles(string $pattern, array $paths, string $baseDir): array
    {
        $pattern = trim($pattern, '"\'');
        if (! str_starts_with($pattern, '/')) {
            $pattern = rtrim($baseDir, '/').'/'.$pattern;
        }

        $matches = array_values(array_filter($paths, function (string $path) use ($pattern): bool {
            if (strpbrk($pattern, '*?[') !== false) {
                return fnmatch($pattern, $path, FNM_PATHNAME);
            }

            return $path === $pattern || str_starts_with($path, rtrim($pattern, '/').'/');
        }));
        sort($matches, SORT_STRING);

        return $matches;
    }

    /**
     * Depth-first walk over a tree, yielding every node with the chain of enclosing blocks.
     *
     * @param  array<int, array>  $nodes
     * @return \Generator<int, array{node: array, parents: array<int, array>}>
     */
    public static function walk(array $nodes, array $parents = []): \Generator
    {
        foreach ($nodes as $node) {
            yield ['node' => $node, 'parents' => $parents];
            if ($node['block'] !== null) {
                yield from self::walk($node['block'], [...$parents, $node]);
            }
        }
    }
}
