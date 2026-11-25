<?php

namespace App\Services\ConfigAudit\Checks\Php;

use App\Services\ConfigAudit\ConfigCheck;
use App\Services\ConfigAudit\Finding;
use App\Services\ConfigAudit\Reference;
use App\Services\ConfigAudit\ScanFacts;

/**
 * Reports once that pool checks were skipped because `php-fpm -tt` could not run.
 */
class FpmPoolConfiguration extends ConfigCheck
{
    public function reference(): array
    {
        return Reference::internal('php-fpm -tt is needed to read the pool settings');
    }

    public function name(): string
    {
        return 'PHP-FPM Pool Configuration';
    }

    public function pillar(): string
    {
        return 'performance';
    }

    public function evaluate(ScanFacts $facts): ?Finding
    {
        $fpm = $facts->php['fpm'] ?? null;

        if (! is_array($fpm) || ! array_key_exists('pools', $fpm) || $fpm['pools'] !== null) {
            return null;
        }

        return $this->unverified('Could not read the pool configuration (php-fpm -tt needs root access), so pm.max_children sizing was skipped.');
    }
}
