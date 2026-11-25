<?php

namespace App\Services\ConfigAudit\Checks\Database;

use App\Services\ConfigAudit\Finding;
use App\Services\ConfigAudit\Reference;
use App\Services\ConfigAudit\ScanFacts;

/**
 * The InnoDB buffer pool keeps hot data in RAM. The 128 MB default is far too small on a bigger server.
 */
class MysqlBufferPool extends DatabaseCheck
{
    protected const DEFAULT_BYTES = 134217728;

    public function __construct()
    {
        parent::__construct('mysql');
    }

    public function reference(): array
    {
        return Reference::link('MySQL manual: innodb_buffer_pool_size', 'https://dev.mysql.com/doc/refman/8.4/en/innodb-parameters.html#sysvar_innodb_buffer_pool_size');
    }

    public function name(): string
    {
        return 'MySQL/MariaDB InnoDB Buffer Pool';
    }

    public function pillar(): string
    {
        return 'performance';
    }

    public function evaluate(ScanFacts $facts): ?Finding
    {
        $data = $this->engineData($facts);
        $bytes = (int) ($data['variables']['innodb_buffer_pool_size'] ?? 0);
        if ($data === null || $bytes === 0 || $facts->ramTotalMb() < 4096) {
            return null;
        }

        $currentMb = (int) round($bytes / 1024 ** 2);
        if ($bytes > self::DEFAULT_BYTES) {
            return $this->passed("Buffer pool is {$currentMb} MB.");
        }

        // A quarter of RAM is a safe start on a server shared with a web server and PHP.
        $recommendedMb = $this->ramShareMb($facts, 0.25);

        return $this->failed('warning', 5, "InnoDB buffer pool is still the {$currentMb} MB default on a ".round($facts->ramTotalMb() / 1024, 1).' GB server.', $this->recommendation(
            'database',
            'warning',
            'Enlarge the InnoDB Buffer Pool',
            "The buffer pool is {$currentMb} MB, the factory default. With ".round($facts->ramTotalMb() / 1024, 1).' GB of RAM the database keeps re-reading data from disk that could stay in memory.',
            "innodb_buffer_pool_size = {$currentMb}M",
            "innodb_buffer_pool_size = {$recommendedMb}M",
            'Fewer disk reads, faster queries and lower I/O wait. A quarter of RAM leaves room for the web server and PHP.',
            $facts->mysqlDropInCommand(['innodb_buffer_pool_size' => "{$recommendedMb}M"]),
        ));
    }
}
