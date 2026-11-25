<?php

namespace App\Services\ConfigAudit\Checks\Database;

use App\Services\ConfigAudit\Finding;
use App\Services\ConfigAudit\Reference;
use App\Services\ConfigAudit\ScanFacts;

/**
 * A Redis on localhost without a password is open to every local user and every web app hack.
 * The public-listener case is scored by PublicListener.
 */
class RedisPassword extends DatabaseCheck
{
    public function __construct()
    {
        parent::__construct('redis');
    }

    public function reference(): array
    {
        return Reference::link('Redis docs: security', Reference::REDIS_SECURITY_URL);
    }

    public function name(): string
    {
        return 'Redis Password';
    }

    public function pillar(): string
    {
        return 'security';
    }

    public function evaluate(ScanFacts $facts): ?Finding
    {
        $data = $this->engineData($facts);
        if ($data === null) {
            return null;
        }
        if ($data['password_set'] === null) {
            return null;
        }
        if ($data['password_set']) {
            return $this->passed('Redis requires a password (requirepass is set).');
        }
        if ($facts->databaseExposure('redis') === 'public') {
            return null;
        }

        return $this->advisory('Redis has no requirepass. Only local users can reach it, but any compromised local app can read and change all data.', $this->recommendation(
            'database',
            'info',
            'Set a Password on Redis',
            'Redis has no password. It is only reachable from this server, but any hacked website or script on the same machine gets full access to cached data and sessions.',
            'No requirepass',
            'requirepass <long random password>',
            'Limits the damage of a compromised local application. Update every app that uses Redis with the new password.',
            'c=$(ls /etc/redis/redis.conf /etc/redis.conf 2>/dev/null | head -n 1) && echo "requirepass $(openssl rand -hex 24)" >> "$c" '
                ."&& ({$facts->databaseRestartCommand('redis')})\n"
                .'# The password is now the last "requirepass" line in that file. Put it in the .env of every app using Redis (REDIS_PASSWORD).',
        ));
    }
}
