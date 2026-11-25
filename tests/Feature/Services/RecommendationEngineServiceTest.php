<?php

namespace Tests\Feature\Services;

use App\Models\RecommendationEvent;
use App\Models\Server;
use App\Models\ServerLog;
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

    public function test_fixed_finding_is_reopened_when_the_next_scan_still_detects_it(): void
    {
        $server = Server::factory()->create();
        $engine = app(RecommendationEngineService::class);

        $engine->generate($server, $this->scanWith($server, firewallActive: false));
        $this->firewallRecommendation($server)->update(['status' => ServerRecommendation::Fixed]);

        $engine->generate($server, $this->scanWith($server, firewallActive: false));

        $this->assertSame(ServerRecommendation::Open, $this->firewallRecommendation($server)->status);
        $this->assertSame(1, ServerRecommendation::where('server_id', $server->id)->count());
        $event = RecommendationEvent::where('server_id', $server->id)->sole();
        $this->assertSame(RecommendationEvent::Redetected, $event->event);
        $this->assertNull($event->user_name);
    }

    public function test_accepted_exception_survives_rescans_until_its_review_date(): void
    {
        $server = Server::factory()->create();
        $engine = app(RecommendationEngineService::class);

        $engine->generate($server, $this->scanWith($server, firewallActive: false));
        $this->firewallRecommendation($server)->update([
            'status' => ServerRecommendation::Accepted, 'exception_reason' => 'Upstream firewall', 'review_at' => now()->addDays(10)->toDateString(),
        ]);

        $engine->generate($server, $this->scanWith($server, firewallActive: false));

        $this->assertSame(ServerRecommendation::Accepted, $this->firewallRecommendation($server)->status);
        $this->assertSame('Upstream firewall', $this->firewallRecommendation($server)->exception_reason);
        $this->assertSame(0, RecommendationEvent::where('server_id', $server->id)->count());

        $this->travel(10)->days();
        $engine->generate($server, $this->scanWith($server, firewallActive: false));

        $finding = $this->firewallRecommendation($server);
        $this->assertSame(ServerRecommendation::Open, $finding->status);
        $this->assertNull($finding->exception_reason);
        $this->assertNull($finding->review_at);
        $this->assertSame(RecommendationEvent::ExceptionExpired, RecommendationEvent::where('server_id', $server->id)->sole()->event);
    }

    public function test_accepted_exception_without_review_date_stays_accepted(): void
    {
        $server = Server::factory()->create();
        $engine = app(RecommendationEngineService::class);

        $engine->generate($server, $this->scanWith($server, firewallActive: false));
        $this->firewallRecommendation($server)->update(['status' => ServerRecommendation::Accepted, 'exception_reason' => 'Upstream firewall']);

        $this->travel(400)->days();
        $engine->generate($server, $this->scanWith($server, firewallActive: false));

        $this->assertSame(ServerRecommendation::Accepted, $this->firewallRecommendation($server)->status);
    }

    public function test_fixed_log_alert_stays_fixed_while_the_incident_is_still_in_the_log(): void
    {
        $server = Server::factory()->create();
        ServerLog::create([
            'server_id' => $server->id, 'log_type' => 'syslog', 'file_path' => '/var/log/syslog',
            'summary' => ['oom_killer_incidents' => 2],
        ]);
        $engine = app(RecommendationEngineService::class);

        $engine->generate($server, $this->scanWith($server, firewallActive: true));
        $alert = ServerRecommendation::where('server_id', $server->id)->where('category', 'log_issue')->sole();
        $alert->update(['status' => ServerRecommendation::Fixed]);

        $engine->generate($server, $this->scanWith($server, firewallActive: true));

        $this->assertSame(ServerRecommendation::Fixed, $alert->fresh()->status);
    }

    public function test_disk_usage_above_80_percent_is_a_warning_and_above_90_is_critical(): void
    {
        $server = Server::factory()->create();
        $engine = app(RecommendationEngineService::class);

        $diskFinding = function (string $percent) use ($server, $engine): ?ServerRecommendation {
            $scan = $this->scanWith($server, firewallActive: true);
            $scan->update(['system_config' => $scan->system_config + ['disk_total_gb' => 50.0, 'disk_used_gb' => 40.0, 'disk_percent' => $percent]]);
            $engine->generate($server, $scan);

            return ServerRecommendation::where('server_id', $server->id)->where('rule_key', 'resource:free-up-disk-space-on')->first();
        };

        $this->assertNull($diskFinding('80%'));
        $this->assertSame('warning', $diskFinding('81%')->severity);
        $critical = $diskFinding('95%');
        $this->assertSame('critical', $critical->severity);
        $this->assertSame('95% used', $critical->current_value);
        $this->assertStringContainsString('apt-get clean', $critical->fix_command);
        $this->assertNull($diskFinding('12%'));
    }

    public function test_scan_without_disk_data_gives_no_disk_finding(): void
    {
        $server = Server::factory()->create();

        app(RecommendationEngineService::class)->generate($server, $this->scanWith($server, firewallActive: true));

        $this->assertSame(0, ServerRecommendation::where('server_id', $server->id)->where('category', 'resource')->count());
    }

    public function test_findings_store_their_guideline_and_internal_rules_say_so(): void
    {
        $server = Server::factory()->create();
        ServerLog::create([
            'server_id' => $server->id, 'log_type' => 'syslog', 'file_path' => '/var/log/syslog',
            'parsed_issues' => [['type' => 'service_failures', 'level' => 'warning', 'count' => 2, 'message' => 'Units failed']],
        ]);
        $scan = $this->scanWith($server, firewallActive: false, ramUsedMb: 7500);
        $scan->update(['ssh_config' => ['permit_root_login' => 'no', 'port' => 22, 'is_default_port' => true]]);

        app(RecommendationEngineService::class)->generate($server, $scan);

        $firewall = $this->firewallRecommendation($server);
        $this->assertSame('CIS Benchmark for Linux: a host-based firewall is installed and active', $firewall->reference_title);
        $this->assertSame('https://www.cisecurity.org/cis-benchmarks', $firewall->reference_url);

        $internal = ServerRecommendation::where('server_id', $server->id)
            ->where(fn ($query) => $query->whereIn('category', ['resource', 'log_issue'])->orWhere('rule_key', 'security:change-default-ssh-port'))
            ->get();
        $this->assertCount(3, $internal);
        foreach ($internal as $finding) {
            $this->assertStringStartsWith('Internal rule (no external standard):', $finding->reference_title, $finding->title);
            $this->assertNull($finding->reference_url);
        }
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
        $first->update(['status' => ServerRecommendation::Accepted, 'exception_reason' => 'Scaling next month']);

        $engine->generate($server, $this->scanWith($server, firewallActive: true, ramUsedMb: 7500));

        $current = ServerRecommendation::where('server_id', $server->id)->sole();
        $this->assertSame($first->id, $current->id);
        $this->assertStringContainsString('(94%)', $current->title);
        $this->assertSame(ServerRecommendation::Accepted, $current->status);
    }
}
