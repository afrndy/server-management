<?php

namespace App\Services\ConfigAudit\Checks\Database;

use App\Services\ConfigAudit\Finding;
use App\Services\ConfigAudit\Reference;
use App\Services\ConfigAudit\ScanFacts;

/**
 * LOAD DATA LOCAL lets an SQL injection read files from the client side; modern defaults keep it off.
 */
class MysqlLocalInfile extends DatabaseCheck
{
    public function __construct()
    {
        parent::__construct('mysql');
    }

    public function reference(): array
    {
        return Reference::link('MySQL manual: security considerations for LOAD DATA LOCAL', 'https://dev.mysql.com/doc/refman/8.4/en/load-data-local-security.html');
    }

    public function name(): string
    {
        return 'MySQL/MariaDB local_infile';
    }

    public function pillar(): string
    {
        return 'security';
    }

    public function evaluate(ScanFacts $facts): ?Finding
    {
        $data = $this->engineData($facts);
        if ($data === null || $data['variables'] === null) {
            return null;
        }

        $value = strtoupper((string) ($data['variables']['local_infile'] ?? ''));
        if ($value === '') {
            return null;
        }
        if (! in_array($value, ['ON', '1'], true)) {
            return $this->passed('local_infile is disabled.');
        }

        return $this->failed('warning', 5, 'local_infile is ON, which lets a SQL injection read files through LOAD DATA LOCAL.', $this->recommendation(
            'database',
            'warning',
            'Disable local_infile in '.$this->label($facts),
            'local_infile is enabled. If an application has a SQL injection flaw, an attacker can use LOAD DATA LOCAL INFILE to pull files off the machine that runs the query.',
            'local_infile = ON',
            'local_infile = 0',
            'Removes a common step in SQL-injection data theft. Normal applications do not need it.',
            $facts->mysqlDropInCommand(['local_infile' => '0']),
        ));
    }
}
