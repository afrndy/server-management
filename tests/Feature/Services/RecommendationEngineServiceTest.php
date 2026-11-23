<?php

namespace Tests\Feature\Services;

use App\Models\RecommendationEvent;
use App\Models\Server;
use App\Models\ServerRecommendation;
use App\Models\ServerScan;
use App\Services\RecommendationEngineService;
use Illuminate\Foundation\Testing\LazilyRefreshDatabase;
use Tests\TestCase;

class RecommendationEngineServiceTest extends TestCase
{
    use LazilyRefreshDatabase;

    protected function scanWith(Server $server, bool $firewallActive, int $ramUsedMb = 1000, string $osFamily = 'debian'): ServerScan
    {
        return ServerScan::create([
            'server_id' => $server->id,
            'scanned_at' => now(),
            'system_config' => ['ram_total_mb' => 8000, 'ram_used_mb' => $ramUsedMb, 'swap_total_mb' => 2048, 'os_family' => $osFamily],
            'nginx_config' => ['installed' => false],
            'apache_config' => ['installed' => false],
            'php_config' => ['installed' => false],
            'ssh_config' => ['permit_root_login' => 'no', 'password_authentication' => 'no', 'port' => 2222, 'is_default_port' => false],
            'security_config' => ['firewall_active' => $firewallActive, 'fail2ban_active' => true, 'pending_security_updates' => 0],
        ]);
    }

    protected function firewallRecommendation(Server $server): ?ServerRecommendation
    {
        return ServerRecommendation::where('server_id', $server->id)->where('rule_key', 'security:enable-firewall')->first();
    }

    public function test_resolved_mark_survives_rescan_when_issue_is_still_detected(): void
    {
        $server = Server::factory()->create();
        $engine = app(RecommendationEngineService::class);

        $engine->generate($server, $this->scanWith($server, firewallActive: false));
        $this->firewallRecommendation($server)->update(['is_resolved' => true]);

        $engine->generate($server, $this->scanWith($server, firewallActive: false));

        $this->assertTrue($this->firewallRecommendation($server)->is_resolved);
        $this->assertSame(1, ServerRecommendation::where('server_id', $server->id)->count());
    }

    public function test_rhel_server_gets_firewalld_fix_instead_of_ufw(): void
    {
        $server = Server::factory()->create();

        app(RecommendationEngineService::class)->generate($server, $this->scanWith($server, firewallActive: false, osFamily: 'rhel'));

        $fix = $this->firewallRecommendation($server)->fix_command;
        $this->assertStringContainsString('systemctl enable --now firewalld', $fix);
        $this->assertStringContainsString('--add-port=2222/tcp', $fix);
        $this->assertStringNotContainsString('ufw', $fix);
    }

    public function test_debian_server_gets_ufw_fix(): void
    {
        $server = Server::factory()->create();

        app(RecommendationEngineService::class)->generate($server, $this->scanWith($server, firewallActive: false, osFamily: 'debian'));

        $this->assertStringContainsString('ufw --force enable', $this->firewallRecommendation($server)->fix_command);
    }

    public function test_root_login_fix_uses_a_drop_in_that_wins_over_rhel_installer_defaults(): void
    {
        $server = Server::factory()->create();
        $scan = $this->scanWith($server, firewallActive: true, osFamily: 'rhel');
        $scan->update(['ssh_config' => ['permit_root_login' => 'yes', 'port' => 2222, 'is_default_port' => false]]);

        app(RecommendationEngineService::class)->generate($server, $scan);

        $fix = ServerRecommendation::where('server_id', $server->id)->where('rule_key', 'security:disable-direct-root-login-via-ssh')->sole()->fix_command;
        $this->assertStringContainsString("echo 'PermitRootLogin prohibit-password' >> /etc/ssh/sshd_config.d/00-server-hardening.conf", $fix);
        $this->assertStringContainsString('sshd -t && systemctl reload sshd', $fix);
    }

    public function test_finding_is_removed_once_the_issue_is_fixed(): void
    {
        $server = Server::factory()->create();
        $engine = app(RecommendationEngineService::class);

        $engine->generate($server, $this->scanWith($server, firewallActive: false));
        $engine->generate($server, $this->scanWith($server, firewallActive: true));

        $this->assertNull($this->firewallRecommendation($server));
        $event = RecommendationEvent::where('server_id', $server->id)->sole();
        $this->assertSame(RecommendationEvent::NoLongerDetected, $event->event);
        $this->assertSame('security:enable-firewall', $event->rule_key);
        $this->assertNull($event->user_name);
    }

    public function test_still_detected_findings_add_nothing_to_the_history(): void
    {
        $server = Server::factory()->create();
        $engine = app(RecommendationEngineService::class);

        $engine->generate($server, $this->scanWith($server, firewallActive: false));
        $engine->generate($server, $this->scanWith($server, firewallActive: false));

        $this->assertSame(0, RecommendationEvent::where('server_id', $server->id)->count());
    }

    public function test_duplicate_findings_sharing_a_rule_key_are_all_removed_once_gone(): void
    {
        $server = Server::factory()->create();
        foreach (['22 Failed Logins', '18 Failed Logins'] as $count) {
            ServerRecommendation::create([
                'server_id' => $server->id, 'category' => 'log_issue', 'severity' => 'critical',
                'rule_key' => 'log_issue:log-alert-ssh-brute-force-attack-in-progress',
                'title' => "Log Alert: SSH Brute-Force Attack In Progress ({$count})",
                'description' => 'd', 'current_value' => 'c', 'recommended_value' => 'r', 'impact' => 'i', 'fix_command' => 'f',
                'is_resolved' => false,
            ]);
        }

        app(RecommendationEngineService::class)->generate($server, $this->scanWith($server, firewallActive: true));

        $this->assertSame(0, ServerRecommendation::where('server_id', $server->id)->count());
        $this->assertSame(1, RecommendationEvent::where('server_id', $server->id)->count());
    }

    public function test_finding_with_changing_numbers_in_title_is_updated_in_place(): void
    {
        $server = Server::factory()->create();
        $engine = app(RecommendationEngineService::class);

        $engine->generate($server, $this->scanWith($server, firewallActive: true, ramUsedMb: 7000));
        $first = ServerRecommendation::where('server_id', $server->id)->sole();
        $first->update(['is_resolved' => true]);

        $engine->generate($server, $this->scanWith($server, firewallActive: true, ramUsedMb: 7500));

        $current = ServerRecommendation::where('server_id', $server->id)->sole();
        $this->assertSame($first->id, $current->id);
        $this->assertStringContainsString('(94%)', $current->title);
        $this->assertTrue($current->is_resolved);
    }
}
