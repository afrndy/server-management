<?php

namespace App\Services\ConfigAudit\Checks\Database;

use App\Services\ConfigAudit\Finding;
use App\Services\ConfigAudit\Reference;
use App\Services\ConfigAudit\ScanFacts;

/**
 * "trust" in pg_hba.conf lets a connection in without any password.
 */
class PostgresqlTrustAuth extends DatabaseCheck
{
    public function __construct()
    {
        parent::__construct('postgresql');
    }

    public function reference(): array
    {
        return Reference::link('PostgreSQL docs: trust authentication', 'https://www.postgresql.org/docs/current/auth-trust.html');
    }

    public function name(): string
    {
        return 'PostgreSQL Passwordless Access (trust)';
    }

    public function pillar(): string
    {
        return 'security';
    }

    public function evaluate(ScanFacts $facts): ?Finding
    {
        $data = $this->engineData($facts);
        if ($data === null || $data['hba_trust'] === null) {
            return null;
        }

        $host = (int) $data['hba_trust']['host'];
        $local = (int) $data['hba_trust']['local'];
        if ($host === 0 && $local === 0) {
            return $this->passed('pg_hba.conf has no "trust" rules; every login needs a password or peer match.');
        }

        $inspect = "f=\$(runuser -u postgres -- psql -X -At -c 'SHOW hba_file') && grep -nw trust \"\$f\"\n"
            ."# Change each \"trust\" to scram-sha-256 (or peer for local), then: runuser -u postgres -- psql -c 'SELECT pg_reload_conf();'\n"
            .'# Set passwords first for roles that connect this way, or those connections will fail.';

        if ($host === 0) {
            return $this->advisory("pg_hba.conf has {$local} local \"trust\" rule".($local === 1 ? '' : 's').': any user on this server can act as a database user without a password.', $this->recommendation(
                'database',
                'info',
                'Replace Local "trust" Rules in pg_hba.conf',
                "{$local} local rule".($local === 1 ? '' : 's').' use trust. Any process on this server, including a hacked website, can connect as a database user without a password.',
                "{$local} local trust rule".($local === 1 ? '' : 's'),
                'peer or scram-sha-256',
                'Stops other local accounts from using the database without credentials.',
                $inspect,
            ));
        }

        return $this->failed('critical', 20, "pg_hba.conf has {$host} network \"trust\" rule".($host === 1 ? '' : 's').': those hosts connect without a password.', $this->recommendation(
            'database',
            'critical',
            'Remove Network "trust" Rules from pg_hba.conf',
            "{$host} rule".($host === 1 ? '' : 's').' for network clients use trust, so matching machines connect to PostgreSQL without any password.',
            "{$host} network trust rule".($host === 1 ? '' : 's'),
            'scram-sha-256',
            'Closes passwordless database access from the network.',
            $inspect,
        ));
    }
}
