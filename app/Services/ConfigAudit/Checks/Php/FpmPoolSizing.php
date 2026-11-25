<?php

namespace App\Services\ConfigAudit\Checks\Php;

use App\Services\ConfigAudit\ConfigCheck;
use App\Services\ConfigAudit\Finding;
use App\Services\ConfigAudit\Reference;
use App\Services\ConfigAudit\ScanFacts;

/**
 * Sizes pm.max_children from the RAM that is really left for PHP and the measured
 * memory of one FPM worker.
 */
class FpmPoolSizing extends ConfigCheck
{
    /**
     * Per-worker estimate when no FPM worker was running during the scan.
     */
    public const FALLBACK_WORKER_MB = 64;

    public function reference(): array
    {
        return Reference::link('PHP manual: FPM configuration (pm.max_children)', Reference::PHP_FPM_URL);
    }

    public function name(): string
    {
        return 'PHP-FPM Pool Sizing';
    }

    public function pillar(): string
    {
        return 'performance';
    }

    /**
     * @return array{pools: array<int, array<string, string>>, total_max_children: int, worker_mb: float, measured: bool, available_mb: int, peak_mb: int, recommended: int, saturation_events: int}|null
     */
    public static function estimate(ScanFacts $facts): ?array
    {
        $fpm = $facts->php['fpm'] ?? null;
        if (! is_array($fpm) || ! is_array($fpm['pools'] ?? null) || $fpm['pools'] === [] || $facts->ramTotalMb() <= 0) {
            return null;
        }

        $ramTotal = $facts->ramTotalMb();
        $measured = ($fpm['avg_process_mb'] ?? 0) > 0;
        $workerMb = $measured ? max(16.0, (float) $fpm['avg_process_mb']) : (float) self::FALLBACK_WORKER_MB;

        // RAM used by everything except PHP-FPM (database, web server, OS), plus a safety reserve.
        $otherUsed = max(0, $facts->ramUsedMb() - (int) ($fpm['total_process_mb'] ?? 0));
        $reserve = max(256, (int) round($ramTotal * 0.1));
        $available = max((int) round($ramTotal * 0.2), $ramTotal - $otherUsed - $reserve);

        $totalMaxChildren = array_sum(array_map(fn (array $pool): int => (int) ($pool['pm.max_children'] ?? 0), $fpm['pools']));

        return [
            'pools' => $fpm['pools'],
            'total_max_children' => $totalMaxChildren,
            'worker_mb' => round($workerMb, 1),
            'measured' => $measured,
            'available_mb' => $available,
            'peak_mb' => (int) round($totalMaxChildren * $workerMb),
            'recommended' => max(2, (int) floor($available / $workerMb)),
            'saturation_events' => (int) ($fpm['max_children_reached'] ?? 0),
        ];
    }

    public function evaluate(ScanFacts $facts): ?Finding
    {
        $estimate = self::estimate($facts);
        if ($estimate === null) {
            return null;
        }

        $current = $estimate['total_max_children'];
        $recommended = $estimate['recommended'];
        $basis = ($estimate['measured'] ? "measured ~{$estimate['worker_mb']} MB per worker" : 'assumed '.self::FALLBACK_WORKER_MB.' MB per worker (no worker was running)')
            .", ~{$estimate['available_mb']} MB of RAM available for PHP";

        if ($estimate['peak_mb'] > $estimate['available_mb'] * 1.1) {
            return $this->failed('critical', 15, "pm.max_children totals {$current}: at full load PHP-FPM needs ~{$estimate['peak_mb']} MB but only ~{$estimate['available_mb']} MB is free.", $this->recommendation(
                'php',
                'critical',
                'Lower PHP-FPM pm.max_children to Fit Available RAM',
                "All pools together may start {$current} workers ({$basis}). Under a traffic spike that is ~{$estimate['peak_mb']} MB, more than the server can give, so the kernel OOM-killer will start killing PHP, MySQL or Nginx.",
                "pm.max_children = {$current} (total)",
                "pm.max_children = {$recommended} (total)",
                'Turns overload into short request queuing instead of crashed services.',
                $this->fixCommand($facts, $estimate),
            ));
        }

        if ($estimate['saturation_events'] > 0 && $current < $recommended) {
            return $this->failed('warning', 10, "Pool limit reached {$estimate['saturation_events']}x; RAM allows up to {$recommended} workers (now {$current}).", $this->recommendation(
                'php',
                'warning',
                'Raise PHP-FPM pm.max_children (Pool Limit Reached)',
                "The PHP-FPM log reports \"server reached pm.max_children\" {$estimate['saturation_events']} time(s): requests waited for a free worker, which shows up as slow pages and 502/504 errors. RAM allows more workers ({$basis}).",
                "pm.max_children = {$current} (total)",
                "pm.max_children = {$recommended} (total)",
                'Removes request queuing and the 502/504 errors it causes during busy periods.',
                $this->fixCommand($facts, $estimate),
            ));
        }

        if ($estimate['saturation_events'] > 0) {
            return $this->failed('warning', 10, "Pool limit reached {$estimate['saturation_events']}x and there is no RAM left for more workers.", $this->recommendation(
                'php',
                'warning',
                'PHP-FPM Pool Saturated Without RAM Headroom',
                "The PHP-FPM log reports \"server reached pm.max_children\" {$estimate['saturation_events']} time(s), but the pools ({$current} workers) already use the RAM available ({$basis}). Adding workers would risk the OOM-killer.",
                "pm.max_children = {$current} (total)",
                'More RAM, or less memory/time per request',
                'Handles the traffic without queuing or memory exhaustion.',
                "# Find slow scripts and memory-heavy requests first:\ngrep -h 'executing too slow' /var/log/php*-fpm.log /var/log/php-fpm/*.log 2>/dev/null | tail -n 20\nps -eo rss,args --sort=-rss | grep 'php-fpm: pool' | head -n 10",
            ));
        }

        return $this->passed("pm.max_children totals {$current}, fits in RAM ({$basis}; up to {$recommended} possible).");
    }

    /**
     * Distribute the recommended total over the pools in proportion to their current size.
     *
     * @param  array{pools: array<int, array<string, string>>, total_max_children: int, recommended: int}  $estimate
     */
    protected function fixCommand(ScanFacts $facts, array $estimate): string
    {
        $lines = [];
        $poolCount = count($estimate['pools']);

        foreach ($estimate['pools'] as $pool) {
            $name = (string) ($pool['name'] ?? '');
            if (! preg_match('/^[A-Za-z0-9_-]+$/', $name)) {
                continue;
            }

            $share = $estimate['total_max_children'] > 0 ? ((int) ($pool['pm.max_children'] ?? 0)) / $estimate['total_max_children'] : 1 / $poolCount;
            $children = max(1, (int) floor($estimate['recommended'] * $share));
            $settings = ['pm.max_children' => $children];

            // Spare-server settings must stay below max_children or FPM refuses to start.
            if (($pool['pm'] ?? 'dynamic') === 'dynamic') {
                $minSpare = max(1, intdiv($children, 4));
                $settings += ['pm.start_servers' => $minSpare, 'pm.min_spare_servers' => $minSpare, 'pm.max_spare_servers' => max($minSpare, intdiv($children, 2))];
            }

            $sed = implode(' ', array_map(
                fn (string $key, int $value): string => "-e 's/^[;[:space:]]*".str_replace('.', '\.', $key)."[[:space:]]*=.*/{$key} = {$value}/'",
                array_keys($settings),
                $settings
            ));
            $lines[] = "f=\$(grep -l '^\\[{$name}\\]' {$facts->phpFpmPoolGlob()} 2>/dev/null | head -n 1); [ -n \"\$f\" ] && sed -i -E {$sed} \"\$f\"";
        }

        $lines[] = $facts->phpReloadCommand();

        return implode("\n", $lines);
    }
}
