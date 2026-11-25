<?php

namespace App\Services\ConfigAudit\Checks\Database;

use App\Services\ConfigAudit\Finding;
use App\Services\ConfigAudit\Reference;
use App\Services\ConfigAudit\ScanFacts;

/**
 * shared_buffers is PostgreSQL's own data cache. The 128 MB default is too small on a bigger server.
 */
class PostgresqlSharedBuffers extends DatabaseCheck
{
    public function __construct()
    {
        parent::__construct('postgresql');
    }

    public function reference(): array
    {
        return Reference::link('PostgreSQL docs: shared_buffers', 'https://www.postgresql.org/docs/current/runtime-config-resource.html#GUC-SHARED-BUFFERS');
    }

    public function name(): string
    {
        return 'PostgreSQL shared_buffers';
    }

    public function pillar(): string
    {
        return 'performance';
    }

    public function evaluate(ScanFacts $facts): ?Finding
    {
        $data = $this->engineData($facts);
        $currentMb = $data['shared_buffers_mb'] ?? null;
        if ($data === null || $currentMb === null || $facts->ramTotalMb() < 4096) {
            return null;
        }
        if ($currentMb > 128) {
            return $this->passed("shared_buffers is {$currentMb} MB.");
        }

        $recommendedMb = $this->ramShareMb($facts, 0.25);

        return $this->failed('warning', 5, "shared_buffers is still the {$currentMb} MB default on a ".round($facts->ramTotalMb() / 1024, 1).' GB server.', $this->recommendation(
            'database',
            'warning',
            'Enlarge PostgreSQL shared_buffers',
            "shared_buffers is {$currentMb} MB, the factory default. With ".round($facts->ramTotalMb() / 1024, 1).' GB of RAM PostgreSQL keeps going back to disk for data it could cache.',
            "shared_buffers = {$currentMb}MB",
            "shared_buffers = {$recommendedMb}MB",
            'Fewer disk reads and faster queries. A quarter of RAM is the usual starting point.',
            "runuser -u postgres -- psql -c \"ALTER SYSTEM SET shared_buffers = '{$recommendedMb}MB';\" && {$facts->databaseRestartCommand('postgresql')}",
        ));
    }
}
