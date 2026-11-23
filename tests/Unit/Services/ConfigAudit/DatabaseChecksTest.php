<?php

namespace Tests\Unit\Services\ConfigAudit;

use App\Services\ConfigAudit\ConfigAuditor;
use App\Services\ConfigAudit\Finding;
use App\Services\ConfigAudit\ScanFacts;
use PHPUnit\Framework\TestCase;

class DatabaseChecksTest extends TestCase
{
    /**
     * @param  array<string, mixed>  $database
     * @return array<string, Finding>
     */
    protected function audit(array $database, int $ramMb = 8000, string $osFamily = 'debian'): array
    {
        $system = ['ram_total_mb' => $ramMb, 'ram_used_mb' => 1000, 'os_family' => $osFamily];
        $findings = [];
        foreach ((new ConfigAuditor)->run(new ScanFacts($system, [], [], [], $database)) as $finding) {
            $findings[$finding->name] = $finding;
        }

        return $findings;
    }

    /**
     * @param  array<string, mixed>  $overrides
     * @return array<string, mixed>
     */
    protected function mysql(array $overrides = []): array
    {
        return $overrides + [
            'installed' => true, 'engine' => 'MariaDB', 'version' => '10.11.6', 'active' => true,
            'variables' => ['local_infile' => 'OFF', 'innodb_buffer_pool_size' => '1073741824'],
            'anonymous_users' => 0,
        ];
    }

    /**
     * @param  array<string, mixed>  $overrides
     * @return array<string, mixed>
     */
    protected function redis(array $overrides = []): array
    {
        return $overrides + [
            'installed' => true, 'version' => '7.0.15', 'active' => true,
            'config' => ['bind' => '127.0.0.1'], 'password_set' => true, 'maxmemory_bytes' => 268435456,
        ];
    }

    public function test_scans_without_database_data_get_no_database_findings(): void
    {
        $databaseFindings = array_filter(
            array_keys($this->audit([])),
            fn (string $name): bool => preg_match('/MySQL|PostgreSQL|Redis/', $name) === 1
        );

        $this->assertSame([], $databaseFindings);
    }

    public function test_mysql_on_localhost_passes_the_exposure_check(): void
    {
        $findings = $this->audit(['mysql' => $this->mysql(), 'exposure' => ['mysql' => 'local']]);

        $this->assertSame('passed', $findings['MySQL/MariaDB Network Exposure']->status);
    }

    public function test_mysql_on_all_interfaces_is_a_warning_with_a_bind_address_fix(): void
    {
        $finding = $this->audit(['mysql' => $this->mysql(), 'exposure' => ['mysql' => 'public']])['MySQL/MariaDB Network Exposure'];

        $this->assertSame('warning', $finding->status);
        $this->assertSame(15, $finding->deduction);
        $this->assertSame('database', $finding->recommendation['category']);
        $this->assertStringContainsString('bind-address = 127.0.0.1', $finding->recommendation['fix_command']);
        $this->assertStringContainsString('/etc/mysql/conf.d/', $finding->recommendation['fix_command']);
    }

    public function test_mysql_fix_uses_the_rhel_drop_in_directory(): void
    {
        $finding = $this->audit(['mysql' => $this->mysql(), 'exposure' => ['mysql' => 'public']], osFamily: 'rhel')['MySQL/MariaDB Network Exposure'];

        $this->assertStringContainsString('/etc/my.cnf.d/', $finding->recommendation['fix_command']);
    }

    public function test_redis_public_without_password_is_critical(): void
    {
        $finding = $this->audit([
            'redis' => $this->redis(['password_set' => false, 'config' => ['bind' => '0.0.0.0']]),
            'exposure' => ['redis' => 'public'],
        ])['Redis Network Exposure'];

        $this->assertSame('critical', $finding->status);
        $this->assertSame(25, $finding->deduction);
    }

    public function test_redis_public_with_password_is_only_a_warning(): void
    {
        $finding = $this->audit(['redis' => $this->redis(), 'exposure' => ['redis' => 'public']])['Redis Network Exposure'];

        $this->assertSame('warning', $finding->status);
    }

    public function test_redis_public_with_unreadable_config_is_not_treated_as_password_protected(): void
    {
        $finding = $this->audit([
            'redis' => $this->redis(['password_set' => null, 'config' => null, 'maxmemory_bytes' => null]),
            'exposure' => ['redis' => 'public'],
        ])['Redis Network Exposure'];

        $this->assertSame('critical', $finding->status);
    }

    public function test_redis_without_password_on_localhost_is_advice_without_points(): void
    {
        $findings = $this->audit(['redis' => $this->redis(['password_set' => false]), 'exposure' => ['redis' => 'local']]);

        $this->assertSame('info', $findings['Redis Password']->status);
        $this->assertSame(0, $findings['Redis Password']->deduction);
    }

    public function test_redis_password_check_is_skipped_when_public_exposure_already_covers_it(): void
    {
        $findings = $this->audit(['redis' => $this->redis(['password_set' => false]), 'exposure' => ['redis' => 'public']]);

        $this->assertArrayNotHasKey('Redis Password', $findings);
    }

    public function test_redis_without_memory_limit_is_flagged_with_a_quarter_of_ram(): void
    {
        $finding = $this->audit(['redis' => $this->redis(['maxmemory_bytes' => 0])], ramMb: 8192)['Redis Memory Limit'];

        $this->assertSame('warning', $finding->status);
        $this->assertSame('performance', $finding->pillar);
        $this->assertSame('maxmemory 2048mb', $finding->recommendation['recommended_value']);
    }

    public function test_unreadable_settings_are_reported_once_as_unverified_and_checks_stay_silent(): void
    {
        $findings = $this->audit(['mysql' => $this->mysql(['variables' => null, 'anonymous_users' => null])]);

        $this->assertSame('unknown', $findings['MySQL/MariaDB Settings']->status);
        $this->assertSame(0, $findings['MySQL/MariaDB Settings']->deduction);
        $this->assertArrayNotHasKey('MySQL/MariaDB local_infile', $findings);
        $this->assertArrayNotHasKey('MySQL/MariaDB Anonymous Accounts', $findings);
    }

    public function test_readable_settings_produce_no_unverified_finding(): void
    {
        $findings = $this->audit(['mysql' => $this->mysql()]);

        $this->assertArrayNotHasKey('MySQL/MariaDB Settings', $findings);
    }

    public function test_anonymous_mysql_accounts_cost_points(): void
    {
        $finding = $this->audit(['mysql' => $this->mysql(['anonymous_users' => 2])])['MySQL/MariaDB Anonymous Accounts'];

        $this->assertSame('warning', $finding->status);
        $this->assertSame(10, $finding->deduction);
        $this->assertStringContainsString('2 anonymous accounts', $finding->detail);
    }

    public function test_local_infile_on_is_flagged_and_off_passes(): void
    {
        $on = $this->audit(['mysql' => $this->mysql(['variables' => ['local_infile' => 'ON']])])['MySQL/MariaDB local_infile'];
        $off = $this->audit(['mysql' => $this->mysql()])['MySQL/MariaDB local_infile'];

        $this->assertSame('warning', $on->status);
        $this->assertStringContainsString('local_infile = 0', $on->recommendation['fix_command']);
        $this->assertSame('passed', $off->status);
    }

    public function test_default_buffer_pool_is_flagged_only_on_servers_with_enough_ram(): void
    {
        $small = $this->mysql(['variables' => ['local_infile' => 'OFF', 'innodb_buffer_pool_size' => '134217728']]);

        $this->assertArrayNotHasKey('MySQL/MariaDB InnoDB Buffer Pool', $this->audit(['mysql' => $small], ramMb: 2048));

        $finding = $this->audit(['mysql' => $small], ramMb: 8192)['MySQL/MariaDB InnoDB Buffer Pool'];
        $this->assertSame('warning', $finding->status);
        $this->assertSame('performance', $finding->pillar);
        $this->assertStringContainsString('innodb_buffer_pool_size = 2048M', $finding->recommendation['fix_command']);
    }

    public function test_postgresql_network_trust_is_critical_and_local_trust_is_advice(): void
    {
        $postgres = fn (array $hba): array => ['installed' => true, 'version' => '16.3', 'active' => true, 'settings' => ['listen_addresses' => 'localhost'], 'shared_buffers_mb' => 1024, 'hba_trust' => $hba];

        $network = $this->audit(['postgresql' => $postgres(['local' => 0, 'host' => 1])])['PostgreSQL Passwordless Access (trust)'];
        $local = $this->audit(['postgresql' => $postgres(['local' => 1, 'host' => 0])])['PostgreSQL Passwordless Access (trust)'];
        $clean = $this->audit(['postgresql' => $postgres(['local' => 0, 'host' => 0])])['PostgreSQL Passwordless Access (trust)'];

        $this->assertSame('critical', $network->status);
        $this->assertSame(20, $network->deduction);
        $this->assertSame('info', $local->status);
        $this->assertSame(0, $local->deduction);
        $this->assertSame('passed', $clean->status);
    }

    public function test_postgresql_default_shared_buffers_get_a_quarter_of_ram_fix(): void
    {
        $postgres = ['installed' => true, 'version' => '16.3', 'active' => true, 'settings' => ['listen_addresses' => 'localhost'], 'shared_buffers_mb' => 128, 'hba_trust' => ['local' => 0, 'host' => 0]];

        $finding = $this->audit(['postgresql' => $postgres], ramMb: 16384)['PostgreSQL shared_buffers'];

        $this->assertSame('warning', $finding->status);
        $this->assertStringContainsString("shared_buffers = '4096MB'", $finding->recommendation['fix_command']);
    }

    public function test_not_installed_engines_are_ignored_even_when_a_port_is_listed(): void
    {
        $findings = $this->audit(['mysql' => ['installed' => false], 'exposure' => ['mysql' => 'public']]);

        $this->assertArrayNotHasKey('MySQL/MariaDB Network Exposure', $findings);
    }
}
