<?php

namespace Tests\Feature\Http\Controllers;

use App\Http\Controllers\ReportController;
use App\Models\AuditLog;
use App\Models\Server;
use App\Models\ServerRecommendation;
use App\Models\ServerScan;
use App\Models\User;
use Illuminate\Foundation\Testing\LazilyRefreshDatabase;
use Tests\TestCase;

class ReportControllerTest extends TestCase
{
    use LazilyRefreshDatabase;

    protected function scannedServer(array $attributes = []): Server
    {
        $server = Server::factory()->create($attributes + ['name' => 'Web One', 'last_scanned_at' => now(), 'performance_score' => 85, 'security_score' => 60]);
        ServerScan::create([
            'server_id' => $server->id,
            'scanned_at' => now(),
            'system_config' => ['ram_total_mb' => 8000, 'ram_used_mb' => 2000, 'swap_total_mb' => 2048, 'cpu_cores' => 4],
            'ssh_config' => ['permit_root_login' => 'yes', 'password_authentication' => 'no', 'port' => 2222, 'is_default_port' => false],
            'security_config' => ['firewall_active' => true, 'firewall_type' => 'UFW', 'fail2ban_active' => true, 'pending_security_updates' => 0],
            'incomplete_checks' => ['Nginx config test (nginx -t)'],
        ]);

        return $server;
    }

    public function test_guests_cannot_open_any_report(): void
    {
        $server = $this->scannedServer();

        $this->get(route('reports.server', $server))->assertRedirect(route('login'));
        $this->get(route('reports.server.csv', $server))->assertRedirect(route('login'));
        $this->get(route('reports.fleet.csv'))->assertRedirect(route('login'));
    }

    public function test_viewers_can_open_the_printable_report_without_fix_commands(): void
    {
        $viewer = User::factory()->role('viewer')->create();
        $server = $this->scannedServer();
        ServerRecommendation::create([
            'server_id' => $server->id, 'category' => 'security', 'rule_key' => 'security:root', 'severity' => 'critical',
            'title' => 'Disable Direct Root Login via SSH', 'description' => 'Root can log in.', 'current_value' => 'PermitRootLogin yes',
            'recommended_value' => 'PermitRootLogin no', 'impact' => 'Closes a takeover path.', 'fix_command' => 'sed -i s/yes/no/ /etc/ssh/sshd_config',
        ]);
        ServerRecommendation::create([
            'server_id' => $server->id, 'category' => 'security', 'rule_key' => 'security:done', 'severity' => 'warning',
            'title' => 'Already Fixed Thing', 'description' => 'x', 'current_value' => 'x', 'recommended_value' => 'y', 'impact' => 'z',
            'fix_command' => 'echo secret-fix', 'status' => ServerRecommendation::Fixed,
        ]);

        $response = $this->actingAs($viewer)->get(route('reports.server', $server));

        $response->assertOk()
            ->assertSee('Server report: Web One')
            ->assertSee('Disable Direct Root Login via SSH')
            ->assertSee('PermitRootLogin no')
            ->assertSee('Nginx config test (nginx -t)')
            ->assertSee('SSH Root Login')
            ->assertDontSee('Already Fixed Thing')
            ->assertDontSee('sed -i s/yes/no/')
            ->assertDontSee('secret-fix');
    }

    public function test_report_lists_accepted_exceptions_with_their_reason_apart_from_open_findings(): void
    {
        $viewer = User::factory()->role('viewer')->create();
        $server = $this->scannedServer();
        ServerRecommendation::factory()->for($server)->create(['title' => 'Open Thing']);
        ServerRecommendation::factory()->for($server)->accepted('SIMGOS needs PHP 7.4', '2027-01-31')->create(['title' => 'Upgrade PHP 7.4']);

        $this->actingAs($viewer)->get(route('reports.server', $server))
            ->assertOk()
            ->assertSeeInOrder(['Open recommendations (1)', 'Open Thing', 'Accepted exceptions (1)', 'Upgrade PHP 7.4', 'SIMGOS needs PHP 7.4', '2027-01-31']);
    }

    public function test_report_of_a_server_that_was_never_scanned_says_so(): void
    {
        $viewer = User::factory()->role('viewer')->create();
        $server = Server::factory()->create(['name' => 'Fresh', 'last_scanned_at' => null]);

        $this->actingAs($viewer)->get(route('reports.server', $server))
            ->assertOk()
            ->assertSee('has not been scanned yet');
    }

    public function test_opening_a_report_is_written_to_the_audit_log(): void
    {
        $viewer = User::factory()->role('viewer')->create();
        $server = $this->scannedServer();

        $this->actingAs($viewer)->get(route('reports.server', $server))->assertOk();

        $entry = AuditLog::where('action', 'report.exported')->first();
        $this->assertNotNull($entry);
        $this->assertSame($viewer->id, $entry->user_id);
        $this->assertSame($server->id, $entry->server_id);
    }

    public function test_server_csv_lists_every_check_with_status_and_points(): void
    {
        $viewer = User::factory()->role('viewer')->create();
        $server = $this->scannedServer();

        $response = $this->actingAs($viewer)->get(route('reports.server.csv', $server));

        $response->assertOk();
        $this->assertStringContainsString('text/csv', $response->headers->get('Content-Type'));
        $this->assertStringContainsString('server-report-web-one-', $response->headers->get('Content-Disposition'));
        $csv = $response->streamedContent();
        $this->assertStringStartsWith("\xEF\xBB\xBF".'Pillar,Category,Check,Status,Points,Detail', $csv);
        $this->assertStringContainsString('Security,ssh,"SSH Root Login",Critical,-20,', $csv);
        $this->assertStringContainsString('Security,host,"Fail2ban Brute-Force Shield",Passed,0,', $csv);
        $this->assertSame(1, AuditLog::where('action', 'report.exported')->count());
    }

    public function test_server_csv_of_an_unscanned_server_has_only_the_header(): void
    {
        $viewer = User::factory()->role('viewer')->create();
        $server = Server::factory()->create(['last_scanned_at' => null]);

        $csv = $this->actingAs($viewer)->get(route('reports.server.csv', $server))->streamedContent();

        $this->assertSame('Pillar,Category,Check,Status,Points,Detail', trim(substr($csv, 3)));
    }

    public function test_fleet_csv_has_one_row_per_server_with_open_recommendation_counts(): void
    {
        $viewer = User::factory()->role('viewer')->create();
        $scanned = $this->scannedServer(['name' => 'Alpha']);
        Server::factory()->create(['name' => 'Beta', 'last_scanned_at' => null]);
        foreach (['critical', 'critical', 'warning'] as $index => $severity) {
            ServerRecommendation::create([
                'server_id' => $scanned->id, 'category' => 'security', 'rule_key' => "k{$index}", 'severity' => $severity,
                'title' => "T{$index}", 'description' => 'd', 'current_value' => 'c', 'recommended_value' => 'r', 'impact' => 'i', 'fix_command' => 'f',
            ]);
        }
        ServerRecommendation::create([
            'server_id' => $scanned->id, 'category' => 'security', 'rule_key' => 'resolved', 'severity' => 'critical',
            'title' => 'Resolved', 'description' => 'd', 'current_value' => 'c', 'recommended_value' => 'r', 'impact' => 'i', 'fix_command' => 'f', 'status' => ServerRecommendation::Fixed,
        ]);
        ServerRecommendation::factory()->for($scanned)->accepted()->create(['severity' => 'critical']);

        $csv = $this->actingAs($viewer)->get(route('reports.fleet.csv'))->streamedContent();
        $lines = array_values(array_filter(explode("\n", trim(substr($csv, 3)))));

        $this->assertCount(3, $lines);
        $this->assertStringStartsWith('Server,"IP address",OS,"Web server",Status,"Last scan",Grade', $lines[0]);
        $this->assertMatchesRegularExpression('/^Alpha,.*,B,73,85,60,2,1$/', trim($lines[1]));
        $this->assertMatchesRegularExpression('/^Beta,.*,Never,N\/A,,,,0,0$/', trim($lines[2]));
    }

    public function test_cells_that_start_like_a_spreadsheet_formula_are_neutralised(): void
    {
        $this->assertSame("'=HYPERLINK(\"http://evil\")", ReportController::safeCell('=HYPERLINK("http://evil")'));
        $this->assertSame("'+1+1", ReportController::safeCell('+1+1'));
        $this->assertSame("'-2+3", ReportController::safeCell('-2+3'));
        $this->assertSame("'@SUM(A1)", ReportController::safeCell('@SUM(A1)'));
        $this->assertSame("'\tcmd", ReportController::safeCell("\tcmd"));
        $this->assertSame('Normal text', ReportController::safeCell('Normal text'));
        $this->assertSame('', ReportController::safeCell(''));
        $this->assertSame('42', ReportController::safeCell(42));
        $this->assertSame('-20', ReportController::safeCell(-20), 'Real negative numbers must not be turned into text.');
        $this->assertSame("'-20", ReportController::safeCell('-20'), 'A negative number sent as text by a server is neutralised.');
    }

    public function test_formula_text_from_a_server_is_neutralised_in_the_csv(): void
    {
        $viewer = User::factory()->role('viewer')->create();
        Server::factory()->create(['name' => '=cmd|calc', 'last_scanned_at' => null]);

        $csv = $this->actingAs($viewer)->get(route('reports.fleet.csv'))->streamedContent();

        $this->assertStringContainsString("'=cmd|calc", $csv);
        $this->assertStringNotContainsString("\n=cmd", $csv);
    }

    public function test_score_pages_link_to_the_exports(): void
    {
        $viewer = User::factory()->role('viewer')->create();
        $server = $this->scannedServer();

        $this->actingAs($viewer)->get(route('scoring.show', $server))
            ->assertOk()
            ->assertSee(route('reports.server', $server), false)
            ->assertSee(route('reports.server.csv', $server), false);
        $this->actingAs($viewer)->get(route('scoring.index'))
            ->assertOk()
            ->assertSee(route('reports.fleet.csv'), false);
    }
}
