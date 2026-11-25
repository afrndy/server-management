<?php

namespace App\Services\ConfigAudit\Checks\Database;

use App\Services\ConfigAudit\Finding;
use App\Services\ConfigAudit\Reference;
use App\Services\ConfigAudit\ScanFacts;

/**
 * Redis without a memory limit keeps growing until the kernel kills a process, often the database.
 */
class RedisMaxMemory extends DatabaseCheck
{
    public function __construct()
    {
        parent::__construct('redis');
    }

    public function reference(): array
    {
        return Reference::link('Redis docs: key eviction (maxmemory)', 'https://redis.io/docs/latest/develop/reference/eviction/');
    }

    public function name(): string
    {
        return 'Redis Memory Limit';
    }

    public function pillar(): string
    {
        return 'performance';
    }

    public function evaluate(ScanFacts $facts): ?Finding
    {
        $data = $this->engineData($facts);
        if ($data === null || $data['maxmemory_bytes'] === null) {
            return null;
        }
        if ($data['maxmemory_bytes'] > 0) {
            return $this->passed('Redis memory is capped at '.round($data['maxmemory_bytes'] / 1024 ** 2).' MB.');
        }
        if ($facts->ramTotalMb() === 0) {
            return null;
        }

        $limit = $this->ramShareMb($facts, 0.25);

        return $this->failed('warning', 5, 'Redis has no maxmemory, so it can grow until the server runs out of RAM.', $this->recommendation(
            'database',
            'warning',
            'Set a Memory Limit on Redis',
            'Redis keeps everything in RAM and has no limit configured. A growing cache or queue can use all memory on this '.round($facts->ramTotalMb() / 1024, 1).' GB server and trigger the Linux OOM-killer.',
            'maxmemory 0 (unlimited)',
            "maxmemory {$limit}mb",
            'Keeps the rest of the server (web, database) alive when Redis grows.',
            'c=$(ls /etc/redis/redis.conf /etc/redis.conf 2>/dev/null | head -n 1) && sed -i -E "/^maxmemory[[:space:]]/d" "$c" '
                ."&& echo \"maxmemory {$limit}mb\" >> \"\$c\" && ({$facts->databaseRestartCommand('redis')})",
        ));
    }
}
