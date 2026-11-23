<?php

namespace App\Services\ConfigAudit\Checks\Database;

use App\Services\ConfigAudit\ConfigCheck;
use App\Services\ConfigAudit\ScanFacts;

/**
 * Base for rules about one database engine. The engine data comes from DatabaseParser.
 */
abstract class DatabaseCheck extends ConfigCheck
{
    /**
     * @param  'mysql'|'postgresql'|'redis'  $engine
     */
    public function __construct(protected string $engine) {}

    /**
     * Name shown to the operator, e.g. "MariaDB" or "PostgreSQL".
     */
    protected function label(ScanFacts $facts): string
    {
        return match ($this->engine) {
            'mysql' => (string) ($facts->databaseEngine('mysql')['engine'] ?? 'MySQL'),
            'postgresql' => 'PostgreSQL',
            'redis' => 'Redis',
        };
    }

    /**
     * Installed engine data, or null when the engine is absent on this server.
     *
     * @return array<string, mixed>|null
     */
    protected function engineData(ScanFacts $facts): ?array
    {
        $data = $facts->databaseEngine($this->engine);

        return $data['installed'] ? $data : null;
    }

    /**
     * Installed memory in a whole-number of megabytes for a share of RAM, rounded down to 128 MB steps.
     */
    protected function ramShareMb(ScanFacts $facts, float $share): int
    {
        return max(128, (int) (floor($facts->ramTotalMb() * $share / 128) * 128));
    }
}
