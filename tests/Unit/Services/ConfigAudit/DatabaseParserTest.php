<?php

namespace Tests\Unit\Services\ConfigAudit;

use App\Services\ConfigAudit\Parsers\DatabaseParser;
use PHPUnit\Framework\TestCase;

class DatabaseParserTest extends TestCase
{
    public function test_server_without_any_database_reports_nothing_installed(): void
    {
        $result = (new DatabaseParser)->parse('');

        $this->assertFalse($result['mysql']['installed']);
        $this->assertFalse($result['postgresql']['installed']);
        $this->assertFalse($result['redis']['installed']);
        $this->assertSame(['mysql' => null, 'postgresql' => null, 'redis' => null], $result['exposure']);
    }

    public function test_mariadb_variables_and_anonymous_accounts_are_parsed(): void
    {
        $result = (new DatabaseParser)->parse(implode("\n", [
            '@@listen',
            '0.0.0.0:3306',
            '@@mysql mariadbd  Ver 10.11.6-MariaDB-0ubuntu0.24.04.1 for debian-linux-gnu on x86_64',
            '@@mysql_active',
            'active',
            '@@mysql_variables',
            "bind_address\t0.0.0.0",
            "innodb_buffer_pool_size\t134217728",
            "local_infile\tON",
            "max_connections\t151",
            '@@mysql_anonymous',
            '2',
        ]))['mysql'];

        $this->assertTrue($result['installed']);
        $this->assertSame('MariaDB', $result['engine']);
        $this->assertSame('10.11.6', $result['version']);
        $this->assertTrue($result['active']);
        $this->assertSame('ON', $result['variables']['local_infile']);
        $this->assertSame('134217728', $result['variables']['innodb_buffer_pool_size']);
        $this->assertSame(2, $result['anonymous_users']);
    }

    public function test_mysql_login_errors_leave_variables_unknown_instead_of_empty(): void
    {
        $result = (new DatabaseParser)->parse(implode("\n", [
            '@@mysql mysqld  Ver 8.0.36-0ubuntu0.22.04.1 for Linux on x86_64 ((Ubuntu))',
            '@@mysql_active',
            'active',
            '@@mysql_variables',
            "ERROR 1045 (28000): Access denied for user 'root'@'localhost' (using password: NO)",
            '@@mysql_anonymous',
            "ERROR 1045 (28000): Access denied for user 'root'@'localhost' (using password: NO)",
        ]))['mysql'];

        $this->assertSame('MySQL', $result['engine']);
        $this->assertSame('8.0.36', $result['version']);
        $this->assertNull($result['variables']);
        $this->assertNull($result['anonymous_users']);
    }

    public function test_postgresql_settings_hba_trust_and_buffer_size_are_parsed(): void
    {
        $result = (new DatabaseParser)->parse(implode("\n", [
            '@@postgresql',
            'psql (PostgreSQL) 16.3 (Ubuntu 16.3-1.pgdg24.04+1)',
            '@@postgresql_active',
            'active',
            '@@postgresql_settings',
            'listen_addresses|localhost',
            'shared_buffers|16384',
            'max_connections|100',
            '@@postgresql_hba',
            'read',
            'local 1',
            'host 2',
        ]))['postgresql'];

        $this->assertSame('16.3', $result['version']);
        $this->assertSame('localhost', $result['settings']['listen_addresses']);
        $this->assertSame(128, $result['shared_buffers_mb']);
        $this->assertSame(['local' => 1, 'host' => 2], $result['hba_trust']);
    }

    public function test_unreadable_pg_hba_stays_unknown(): void
    {
        $result = (new DatabaseParser)->parse(implode("\n", [
            '@@postgresql',
            'psql (PostgreSQL) 15.6',
            '@@postgresql_settings',
            'psql: error: connection to server on socket failed: Permission denied',
            '@@postgresql_hba',
        ]))['postgresql'];

        $this->assertNull($result['settings']);
        $this->assertNull($result['hba_trust']);
    }

    public function test_redis_password_is_only_recorded_as_set_and_never_stored(): void
    {
        $result = (new DatabaseParser)->parse(implode("\n", [
            '@@redis',
            'Redis server v=7.0.15 sha=00000000:0 malloc=jemalloc-5.3.0 bits=64 build=abc',
            '@@redis_active',
            'active',
            '@@redis_config',
            'read',
            'bind 127.0.0.1 -::1',
            'protected-mode yes',
            'maxmemory 256mb',
            'requirepass <set>',
        ]))['redis'];

        $this->assertSame('7.0.15', $result['version']);
        $this->assertTrue($result['password_set']);
        $this->assertSame('<set>', $result['config']['requirepass']);
        $this->assertSame(256 * 1024 ** 2, $result['maxmemory_bytes']);
    }

    public function test_redis_without_readable_config_is_unknown(): void
    {
        $result = (new DatabaseParser)->parse("@@redis\nRedis server v=6.2.14 sha=0\n@@redis_active\nactive\n@@redis_config\n")['redis'];

        $this->assertNull($result['config']);
        $this->assertNull($result['password_set']);
        $this->assertNull($result['maxmemory_bytes']);
    }

    public function test_listener_is_public_when_any_non_loopback_address_listens(): void
    {
        $result = (new DatabaseParser)->parse(implode("\n", [
            '@@listen',
            '127.0.0.1:3306',
            '[::1]:5432',
            '0.0.0.0:6379',
            '[::]:6379',
        ]));

        $this->assertSame('local', $result['exposure']['mysql']);
        $this->assertSame('local', $result['exposure']['postgresql']);
        $this->assertSame('public', $result['exposure']['redis']);
    }

    public function test_public_listener_wins_over_a_loopback_listener_on_the_same_port(): void
    {
        $result = (new DatabaseParser)->parse("@@listen\n127.0.0.1:3306\n192.168.1.10:3306\n");

        $this->assertSame('public', $result['exposure']['mysql']);
    }

    public function test_memory_sizes_convert_to_bytes(): void
    {
        $this->assertSame(1024, DatabaseParser::toBytes('1kb'));
        $this->assertSame(256 * 1024 ** 2, DatabaseParser::toBytes('256mb'));
        $this->assertSame(2 * 1024 ** 3, DatabaseParser::toBytes('2G'));
        $this->assertSame(0, DatabaseParser::toBytes('0'));
        $this->assertSame(0, DatabaseParser::toBytes('garbage'));
    }

    public function test_command_never_prints_the_redis_password(): void
    {
        $command = DatabaseParser::command();

        $this->assertStringContainsString('requirepass <set>', $command);
        $this->assertStringNotContainsString('CONFIG GET', $command);
    }

    public function test_mysql_login_uses_root_my_cnf_even_when_sudo_keeps_another_home(): void
    {
        $command = DatabaseParser::command();

        $this->assertStringContainsString('if [ -r /root/.my.cnf ]; then m="mysql --defaults-extra-file=/root/.my.cnf"; fi', $command);
        $this->assertStringContainsString('echo "@@mysql_anonymous"; $m --connect-timeout=5', $command);
    }
}
