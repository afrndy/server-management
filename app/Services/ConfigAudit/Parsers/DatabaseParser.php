<?php

namespace App\Services\ConfigAudit\Parsers;

/**
 * Reads MySQL/MariaDB, PostgreSQL and Redis: whether they run, who can reach them and the few
 * settings that matter for safety and memory. Passwords are never read: Redis requirepass is
 * masked on the server before it is returned, and only a yes/no is kept.
 */
class DatabaseParser
{
    public const MYSQL_PORT = 3306;

    public const POSTGRESQL_PORT = 5432;

    public const REDIS_PORT = 6379;

    protected const MYSQL_VARIABLES = ['bind_address', 'local_infile', 'innodb_buffer_pool_size', 'max_connections', 'slow_query_log'];

    protected const POSTGRESQL_SETTINGS = ['listen_addresses', 'shared_buffers', 'max_connections', 'ssl', 'password_encryption'];

    protected const REDIS_DIRECTIVES = ['bind', 'protected-mode', 'port', 'maxmemory', 'maxmemory-policy', 'appendonly', 'requirepass'];

    public static function command(): string
    {
        $mysqlVariables = "'".implode("','", self::MYSQL_VARIABLES)."'";
        $postgresSettings = "'".implode("','", self::POSTGRESQL_SETTINGS)."'";
        $redisDirectives = implode('|', self::REDIS_DIRECTIVES);

        return implode("\n", [
            'PATH="$PATH:/usr/sbin:/usr/libexec"',
            sprintf('echo "@@listen"; ss -tln 2>/dev/null | awk \'NR>1 {print $4}\' | grep -E ":(%d|%d|%d)$"', self::MYSQL_PORT, self::POSTGRESQL_PORT, self::REDIS_PORT),
            // MySQL / MariaDB: variables and anonymous accounts come from a root login over the local socket.
            'v=$(mariadbd --version 2>/dev/null || mysqld --version 2>/dev/null | head -n 1)',
            'if [ -n "$v" ]; then',
            '  echo "@@mysql $v"',
            '  echo "@@mysql_active"; systemctl is-active mariadb mysql mysqld 2>/dev/null | grep -m1 -x active',
            // sudo/su do not always set HOME=/root, so credentials in /root/.my.cnf are passed explicitly.
            '  m="mysql"; if [ -r /root/.my.cnf ]; then m="mysql --defaults-extra-file=/root/.my.cnf"; fi',
            "  echo \"@@mysql_variables\"; \$m --connect-timeout=5 -N -B -e \"SHOW GLOBAL VARIABLES WHERE Variable_name IN ({$mysqlVariables})\" 2>&1",
            '  echo "@@mysql_anonymous"; $m --connect-timeout=5 -N -B -e "SELECT COUNT(*) FROM mysql.user WHERE user=\'\'" 2>&1',
            'fi',
            // PostgreSQL: settings and pg_hba.conf through the postgres OS account.
            'if command -v psql >/dev/null 2>&1 && ls -d /etc/postgresql /var/lib/pgsql >/dev/null 2>&1; then',
            '  echo "@@postgresql"; psql --version 2>/dev/null | head -n 1',
            '  echo "@@postgresql_active"; systemctl is-active postgresql 2>/dev/null | grep -m1 -x active',
            "  echo \"@@postgresql_settings\"; runuser -u postgres -- psql -X -At -F '|' -c \"SELECT name, setting FROM pg_settings WHERE name IN ({$postgresSettings})\" 2>&1",
            '  echo "@@postgresql_hba"; f=$(runuser -u postgres -- psql -X -At -c "SHOW hba_file" 2>/dev/null)',
            '  if [ -n "$f" ] && [ -r "$f" ]; then echo "read"; grep -vE "^[[:space:]]*(#|\$)" "$f" | grep -wE "trust" | awk \'{c[$1]++} END {for (k in c) print k, c[k]}\'; fi',
            'fi',
            // Redis: the config file, with the password line masked before it leaves the server.
            'if command -v redis-server >/dev/null 2>&1; then',
            '  echo "@@redis"; redis-server --version 2>/dev/null | head -n 1',
            '  echo "@@redis_active"; systemctl is-active redis-server redis valkey 2>/dev/null | grep -m1 -x active',
            '  c=$(ls /etc/redis/redis.conf /etc/redis.conf /etc/redis/6379.conf 2>/dev/null | head -n 1)',
            '  echo "@@redis_config"; if [ -n "$c" ] && [ -r "$c" ]; then echo "read"; '
                ."grep -E \"^[[:space:]]*({$redisDirectives})[[:space:]]\" \"\$c\" | sed -E 's/^[[:space:]]*requirepass[[:space:]].*/requirepass <set>/'; fi",
            'fi',
        ]);
    }

    /**
     * @return array<string, mixed>
     */
    public function parse(string $output): array
    {
        $sections = $this->sections($output);

        return [
            'exposure' => $this->exposure($sections['listen'] ?? ''),
            'mysql' => $this->parseMysql($sections),
            'postgresql' => $this->parsePostgresql($sections),
            'redis' => $this->parseRedis($sections),
        ];
    }

    /**
     * @param  array<string, string>  $sections
     * @return array<string, mixed>
     */
    protected function parseMysql(array $sections): array
    {
        $header = $sections['mysql'] ?? null;
        if ($header === null) {
            return ['installed' => false];
        }

        $text = trim($header);
        $isMariaDb = stripos($text, 'mariadb') !== false;
        $version = preg_match('/(\d+\.\d+(?:\.\d+)?)(?:-MariaDB)?/i', $text, $m) ? $m[1] : 'Unknown';

        $variables = [];
        foreach (preg_split('/\R/', $sections['mysql_variables'] ?? '') as $line) {
            $parts = preg_split('/\s+/', trim($line), 2);
            if (count($parts) === 2 && in_array($parts[0], self::MYSQL_VARIABLES, true)) {
                $variables[$parts[0]] = $parts[1];
            }
        }

        $anonymous = trim($sections['mysql_anonymous'] ?? '');

        return [
            'installed' => true,
            'engine' => $isMariaDb ? 'MariaDB' : 'MySQL',
            'version' => $version,
            'active' => trim($sections['mysql_active'] ?? '') === 'active',
            'variables' => $variables === [] ? null : $variables,
            'anonymous_users' => ctype_digit($anonymous) ? (int) $anonymous : null,
        ];
    }

    /**
     * @param  array<string, string>  $sections
     * @return array<string, mixed>
     */
    protected function parsePostgresql(array $sections): array
    {
        if (! isset($sections['postgresql'])) {
            return ['installed' => false];
        }

        $settings = [];
        foreach (preg_split('/\R/', $sections['postgresql_settings'] ?? '') as $line) {
            $parts = explode('|', trim($line), 2);
            if (count($parts) === 2 && in_array($parts[0], self::POSTGRESQL_SETTINGS, true)) {
                $settings[$parts[0]] = $parts[1];
            }
        }

        $hba = null;
        $hbaLines = preg_split('/\R/', trim($sections['postgresql_hba'] ?? ''));
        if (($hbaLines[0] ?? '') === 'read') {
            $hba = ['local' => 0, 'host' => 0];
            foreach (array_slice($hbaLines, 1) as $line) {
                if (preg_match('/^(local|host|hostssl|hostnossl|hostgssenc|hostnogssenc)\s+(\d+)$/', trim($line), $m)) {
                    $hba[$m[1] === 'local' ? 'local' : 'host'] += (int) $m[2];
                }
            }
        }

        return [
            'installed' => true,
            'version' => preg_match('/(\d+(?:\.\d+)?)\s*(?:\(|$)/', trim($sections['postgresql']), $m) ? $m[1] : 'Unknown',
            'active' => trim($sections['postgresql_active'] ?? '') === 'active',
            'settings' => $settings === [] ? null : $settings,
            'shared_buffers_mb' => isset($settings['shared_buffers']) ? (int) round(((int) $settings['shared_buffers']) * 8 / 1024) : null,
            'hba_trust' => $hba,
        ];
    }

    /**
     * @param  array<string, string>  $sections
     * @return array<string, mixed>
     */
    protected function parseRedis(array $sections): array
    {
        if (! isset($sections['redis'])) {
            return ['installed' => false];
        }

        $config = null;
        $lines = preg_split('/\R/', trim($sections['redis_config'] ?? ''));
        if (($lines[0] ?? '') === 'read') {
            $config = [];
            foreach (array_slice($lines, 1) as $line) {
                $parts = preg_split('/\s+/', trim($line), 2);
                if (count($parts) === 2 && in_array($parts[0], self::REDIS_DIRECTIVES, true)) {
                    $config[$parts[0]] = $parts[0] === 'requirepass' ? '<set>' : trim($parts[1]);
                }
            }
        }

        return [
            'installed' => true,
            'version' => preg_match('/v=(\d+\.\d+\.\d+)/', $sections['redis'], $m) ? $m[1] : 'Unknown',
            'active' => trim($sections['redis_active'] ?? '') === 'active',
            'config' => $config,
            'password_set' => $config === null ? null : isset($config['requirepass']),
            'maxmemory_bytes' => $config === null ? null : self::toBytes($config['maxmemory'] ?? '0'),
        ];
    }

    /**
     * "public" when a listener accepts any address, "local" when only loopback, null when nothing listens.
     *
     * @return array{mysql: ?string, postgresql: ?string, redis: ?string}
     */
    protected function exposure(string $body): array
    {
        $ports = ['mysql' => self::MYSQL_PORT, 'postgresql' => self::POSTGRESQL_PORT, 'redis' => self::REDIS_PORT];
        $exposure = array_fill_keys(array_keys($ports), null);

        foreach (preg_split('/\R/', $body) as $line) {
            if (! preg_match('/^(.*):(\d+)$/', trim($line), $m)) {
                continue;
            }
            $engine = array_search((int) $m[2], $ports, true);
            if ($engine === false) {
                continue;
            }
            $address = trim($m[1], '[]');
            $isLoopback = $address === '::1' || str_starts_with($address, '127.');

            if (! $isLoopback) {
                $exposure[$engine] = 'public';
            } elseif ($exposure[$engine] === null) {
                $exposure[$engine] = 'local';
            }
        }

        return $exposure;
    }

    /**
     * "128M", "2gb" or plain bytes to a byte count.
     */
    public static function toBytes(string $value): int
    {
        if (! preg_match('/^(\d+)\s*([kmg]?)b?$/i', trim($value), $m)) {
            return 0;
        }

        return (int) $m[1] * match (strtolower($m[2])) {
            'k' => 1024,
            'm' => 1024 ** 2,
            'g' => 1024 ** 3,
            default => 1,
        };
    }

    /**
     * @return array<string, string>
     */
    protected function sections(string $output): array
    {
        $sections = [];
        $current = null;

        foreach (preg_split('/\R/', $output) as $line) {
            if (preg_match('/^@@(\w+)\s*(.*)$/', $line, $m)) {
                $current = $m[1];
                $sections[$current] = $m[2] === '' ? '' : $m[2]."\n";

                continue;
            }
            if ($current !== null) {
                $sections[$current] .= $line."\n";
            }
        }

        return $sections;
    }
}
