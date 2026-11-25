<?php

namespace App\Services\ConfigAudit\Checks\Php;

use App\Services\ConfigAudit\ConfigCheck;
use App\Services\ConfigAudit\Finding;
use App\Services\ConfigAudit\Reference;
use App\Services\ConfigAudit\ScanFacts;

class FpmWorkerRecycling extends ConfigCheck
{
    protected const RECOMMENDED_MAX_REQUESTS = 500;

    public function reference(): array
    {
        return Reference::link('PHP manual: FPM configuration (pm.max_requests)', Reference::PHP_FPM_URL);
    }

    public function name(): string
    {
        return 'PHP-FPM Worker Recycling';
    }

    public function pillar(): string
    {
        return 'performance';
    }

    public function evaluate(ScanFacts $facts): ?Finding
    {
        $pools = $facts->php['fpm']['pools'] ?? null;
        if (! is_array($pools) || $pools === []) {
            return null;
        }

        $neverRecycled = array_values(array_filter(
            $pools,
            fn (array $pool): bool => (int) ($pool['pm.max_requests'] ?? 0) === 0 && preg_match('/^[A-Za-z0-9_-]+$/', (string) ($pool['name'] ?? ''))
        ));

        if ($neverRecycled === []) {
            return $this->passed('Every pool recycles its workers (pm.max_requests set).');
        }

        $names = array_column($neverRecycled, 'name');
        $max = self::RECOMMENDED_MAX_REQUESTS;
        $lines = array_map(
            fn (string $name): string => "f=\$(grep -l '^\\[{$name}\\]' {$facts->phpFpmPoolGlob()} 2>/dev/null | head -n 1); [ -n \"\$f\" ] && sed -i -E 's/^[;[:space:]]*pm\\.max_requests[[:space:]]*=.*/pm.max_requests = {$max}/' \"\$f\"",
            $names
        );

        return $this->advisory('Workers are never recycled in pool(s): '.self::summarize($names).'.', $this->recommendation(
            'php',
            'info',
            'Recycle PHP-FPM Workers (pm.max_requests)',
            'pm.max_requests is 0 for '.self::summarize($names).', so a worker lives forever. Small memory leaks in extensions or the application then make workers grow until RAM runs out.',
            'pm.max_requests = 0',
            "pm.max_requests = {$max}",
            'Keeps worker memory flat over days of uptime.',
            implode("\n", [...$lines, $facts->phpReloadCommand()]),
        ));
    }
}
