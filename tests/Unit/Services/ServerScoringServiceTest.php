<?php

namespace Tests\Unit\Services;

use App\Services\ServerScoringService;
use PHPUnit\Framework\TestCase;

class ServerScoringServiceTest extends TestCase
{
    /**
     * @return array{array, array, array, array, array, array}
     */
    protected function hardenedServer(): array
    {
        return [
            ['ram_total_mb' => 8000, 'ram_used_mb' => 2000, 'swap_total_mb' => 2048, 'cpu_cores' => 4],
            ['installed' => true, 'gzip_enabled' => true, 'worker_processes' => 'auto', 'worker_connections' => 2048],
            ['installed' => false],
            ['installed' => true, 'opcache_enabled' => true, 'memory_limit' => '256M'],
            ['permit_root_login' => 'no', 'password_authentication' => 'no', 'port' => 2222, 'is_default_port' => false],
            ['firewall_active' => true, 'firewall_type' => 'UFW', 'fail2ban_active' => true, 'pending_security_updates' => 0],
        ];
    }

    public function test_hardened_server_scores_full_marks_without_deductions(): void
    {
        $audit = (new ServerScoringService)->audit(...$this->hardenedServer());

        $this->assertSame(100, $audit['performance_score']);
        $this->assertSame(100, $audit['security_score']);
        $this->assertSame(0, $audit['total_deductions']);
    }

    public function test_performance_is_floored_at_minimum_and_security_loss_is_capped_per_category(): void
    {
        $audit = (new ServerScoringService)->audit(
            ['ram_total_mb' => 2000, 'ram_used_mb' => 1900, 'swap_total_mb' => 0, 'cpu_cores' => 4],
            ['installed' => true, 'gzip_enabled' => false, 'worker_processes' => '1', 'worker_connections' => 512],
            ['installed' => true, 'mpm_mode' => 'prefork', 'mod_deflate' => false],
            ['installed' => true, 'opcache_enabled' => false, 'memory_limit' => '128M'],
            [],
            ['pending_security_updates' => 12],
        );

        $this->assertSame(15, $audit['performance_score']);
        // Security loses at most 30 points each from SSH and host checks.
        $this->assertSame(40, $audit['security_score']);
    }

    public function test_unreadable_values_are_marked_not_verified_without_penalty(): void
    {
        [$sys, $nginx, $apache, $php, $ssh, $sec] = $this->hardenedServer();
        $ssh['permit_root_login'] = null;
        $ssh['password_authentication'] = null;
        $sec['firewall_active'] = null;
        $apache = ['installed' => true, 'mpm_mode' => 'unknown', 'mod_deflate' => null];

        $audit = (new ServerScoringService)->audit($sys, $nginx, $apache, $php, $ssh, $sec);

        $this->assertSame(100, $audit['performance_score']);
        $this->assertSame(100, $audit['security_score']);
        $unknown = array_column(
            array_filter([...$audit['performance'], ...$audit['security']], fn (array $check): bool => $check['status'] === 'unknown'),
            'name'
        );
        $this->assertEqualsCanonicalizing(
            ['Apache Compression', 'SSH Root Login', 'SSH Password Authentication', 'Host Firewall (UFW / Firewalld)'],
            $unknown
        );
    }

    public function test_missing_keys_from_older_scans_keep_insecure_defaults(): void
    {
        [$sys, $nginx, $apache, $php] = $this->hardenedServer();

        $audit = (new ServerScoringService)->audit($sys, $nginx, $apache, $php, [], []);

        $this->assertSame(40, $audit['security_score']);
    }

    public function test_one_category_cannot_remove_more_than_its_cap(): void
    {
        [$sys, $nginx, $apache, $php, $ssh, $sec] = $this->hardenedServer();
        $ssh = ['permit_root_login' => 'yes', 'password_authentication' => 'yes', 'port' => 22, 'is_default_port' => true];

        $audit = (new ServerScoringService)->audit($sys, $nginx, $apache, $php, $ssh, $sec);

        $this->assertSame(70, $audit['security_score']);
        $this->assertSame(30, $audit['total_deductions']);
    }

    public function test_disk_usage_costs_performance_points_above_80_and_90_percent(): void
    {
        [$sys, $nginx, $apache, $php, $ssh, $sec] = $this->hardenedServer();
        $scoreAt = function (string $percent) use ($sys, $nginx, $apache, $php, $ssh, $sec): array {
            $audit = (new ServerScoringService)->audit(['disk_total_gb' => 50.0, 'disk_percent' => $percent] + $sys, $nginx, $apache, $php, $ssh, $sec);
            $disk = array_values(array_filter($audit['performance'], fn (array $check): bool => $check['name'] === 'Disk Usage (/)'))[0];

            return [$audit['performance_score'], $disk['status']];
        };

        $this->assertSame([100, 'passed'], $scoreAt('80%'));
        $this->assertSame([90, 'warning'], $scoreAt('81%'));
        $this->assertSame([80, 'critical'], $scoreAt('91%'));
    }

    public function test_disk_percent_is_unknown_without_disk_data(): void
    {
        $this->assertNull(ServerScoringService::diskPercent([]));
        $this->assertNull(ServerScoringService::diskPercent(['disk_total_gb' => 0, 'disk_percent' => '0%']));
        $this->assertNull(ServerScoringService::diskPercent(['disk_total_gb' => 20, 'disk_percent' => '-']));
        $this->assertSame(85, ServerScoringService::diskPercent(['disk_total_gb' => 20, 'disk_percent' => '85%']));
    }

    public function test_lowercase_php_memory_limit_is_still_penalized(): void
    {
        [$sys, $nginx, $apache, $php, $ssh, $sec] = $this->hardenedServer();
        $php['memory_limit'] = '128m';

        $audit = (new ServerScoringService)->audit($sys, $nginx, $apache, $php, $ssh, $sec);

        $this->assertSame(95, $audit['performance_score']);
        $this->assertContains('PHP Memory Limit', array_column($audit['performance'], 'name'));
    }
}
