<?php

namespace App\Services\ConfigAudit\Checks\Database;

use App\Services\ConfigAudit\Finding;
use App\Services\ConfigAudit\Reference;
use App\Services\ConfigAudit\ScanFacts;

/**
 * Accounts with an empty user name let anyone log in to the database.
 */
class MysqlAnonymousUsers extends DatabaseCheck
{
    public function __construct()
    {
        parent::__construct('mysql');
    }

    public function reference(): array
    {
        return Reference::link('MySQL manual: mysql_secure_installation', 'https://dev.mysql.com/doc/refman/8.4/en/mysql-secure-installation.html');
    }

    public function name(): string
    {
        return 'MySQL/MariaDB Anonymous Accounts';
    }

    public function pillar(): string
    {
        return 'security';
    }

    public function evaluate(ScanFacts $facts): ?Finding
    {
        $data = $this->engineData($facts);
        if ($data === null || $data['anonymous_users'] === null) {
            return null;
        }
        if ($data['anonymous_users'] === 0) {
            return $this->passed('No anonymous database accounts exist.');
        }

        $count = $data['anonymous_users'];
        $label = $this->label($facts);

        return $this->failed('warning', 10, "{$label} has {$count} anonymous account".($count === 1 ? '' : 's').' (empty user name).', $this->recommendation(
            'database',
            'warning',
            "Remove Anonymous {$label} Accounts",
            "{$label} has {$count} account".($count === 1 ? '' : 's').' with an empty user name. Such accounts match any user name and can let unknown people log in or see other databases.',
            "{$count} anonymous account".($count === 1 ? '' : 's'),
            'No accounts with an empty user name',
            'Closes a login path that needs no knowledge of any valid user name.',
            "mysql -e \"DROP USER IF EXISTS ''@'localhost'; DROP USER IF EXISTS ''@'%'; FLUSH PRIVILEGES;\"\n"
                ."# Check what is left: mysql -e \"SELECT user, host FROM mysql.user WHERE user=''\"",
        ));
    }
}
