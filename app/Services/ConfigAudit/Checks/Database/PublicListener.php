<?php

namespace App\Services\ConfigAudit\Checks\Database;

use App\Services\ConfigAudit\Finding;
use App\Services\ConfigAudit\Reference;
use App\Services\ConfigAudit\ScanFacts;

/**
 * A database should only listen on localhost unless other machines really need it.
 */
class PublicListener extends DatabaseCheck
{
    public function reference(): array
    {
        return match ($this->engine) {
            'mysql' => Reference::link('MySQL manual: bind_address', 'https://dev.mysql.com/doc/refman/8.4/en/server-system-variables.html#sysvar_bind_address'),
            'postgresql' => Reference::link('PostgreSQL docs: listen_addresses', 'https://www.postgresql.org/docs/current/runtime-config-connection.html'),
            'redis' => Reference::link('Redis docs: security', Reference::REDIS_SECURITY_URL),
        };
    }

    public function name(): string
    {
        return match ($this->engine) {
            'mysql' => 'MySQL/MariaDB Network Exposure',
            'postgresql' => 'PostgreSQL Network Exposure',
            'redis' => 'Redis Network Exposure',
        };
    }

    public function pillar(): string
    {
        return 'security';
    }

    public function evaluate(ScanFacts $facts): ?Finding
    {
        $data = $this->engineData($facts);
        $exposure = $facts->databaseExposure($this->engine);
        if ($data === null || $exposure === null) {
            return null;
        }

        $label = $this->label($facts);
        if ($exposure === 'local') {
            return $this->passed("{$label} only accepts connections from this server (localhost).");
        }

        // Redis without a password on a public address is an open door to the whole machine.
        $redisUnprotected = $this->engine === 'redis' && ($data['password_set'] ?? null) !== true;
        $status = $redisUnprotected ? 'critical' : 'warning';
        $deduction = $redisUnprotected ? 25 : 15;

        return $this->failed($status, $deduction, "{$label} listens on all network interfaces, not only localhost.", $this->recommendation(
            'database',
            $status,
            "Restrict {$label} to Localhost",
            "{$label} accepts connections on every network address. Anyone who can reach the port can try to log in"
                .($redisUnprotected ? ', and Redis has no password set, so they can read and wipe all data and often run commands on the server' : '')
                .'. Databases should be reachable only from this server or from a private network behind a firewall.',
            'Listening on 0.0.0.0 / [::]',
            'Listening on 127.0.0.1 only',
            'Removes the most common way databases get breached: automated scans for open database ports.',
            $this->fixCommand($facts),
        ));
    }

    protected function fixCommand(ScanFacts $facts): string
    {
        return match ($this->engine) {
            'mysql' => $facts->mysqlDropInCommand(['bind-address' => '127.0.0.1']),
            'postgresql' => "runuser -u postgres -- psql -c \"ALTER SYSTEM SET listen_addresses = 'localhost';\" && {$facts->databaseRestartCommand('postgresql')}",
            'redis' => 'c=$(ls /etc/redis/redis.conf /etc/redis.conf 2>/dev/null | head -n 1) && sed -i -E "s/^bind .*/bind 127.0.0.1 -::1/" "$c" '
                .'&& (grep -q "^bind " "$c" || echo "bind 127.0.0.1 -::1" >> "$c") '
                .'&& sed -i -E "s/^protected-mode .*/protected-mode yes/" "$c" '
                ."&& ({$facts->databaseRestartCommand('redis')})",
        };
    }
}
