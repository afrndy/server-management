<?php

namespace Tests\Feature\Http\Controllers;

use App\Exceptions\HostKeyMismatchException;
use App\Exceptions\SshConnectionException;
use App\Jobs\ScanServer;
use App\Mail\ServerAlertMail;
use App\Models\AuditLog;
use App\Models\RecommendationEvent;
use App\Models\Server;
use App\Models\ServerLog;
use App\Models\ServerRecommendation;
use App\Models\ServerScan;
use App\Models\User;
use App\Services\SshService;
use Illuminate\Foundation\Testing\LazilyRefreshDatabase;
use Illuminate\Support\Facades\Exceptions;
use Illuminate\Support\Facades\Mail;
use Illuminate\Support\Facades\Queue;
use Mockery\MockInterface;
use PHPUnit\Framework\Attributes\TestWith;
use RuntimeException;
use Tests\TestCase;

class ServerControllerTest extends TestCase
{
    use LazilyRefreshDatabase;

    /**
     * @return array<string, mixed>
     */
    protected function updatePayload(Server $server, array $overrides = []): array
    {
        return array_merge([
            'name' => $server->name,
            'ip_address' => $server->ip_address,
            'ssh_port' => $server->ssh_port,
            'ssh_username' => $server->ssh_username,
            'auth_type' => $server->auth_type,
            'ssh_password' => '',
            'ssh_private_key' => '',
            'ssh_key_passphrase' => '',
            'privilege_mode' => $server->privilege_mode ?? 'auto',
        ], $overrides);
    }

    /**
     * @return array<string, mixed>
     */
    protected function storePayload(array $overrides = []): array
    {
        return array_merge([
            'name' => 'web-01',
            'ip_address' => '10.0.0.5',
            'ssh_port' => 22,
            'ssh_username' => 'budi',
            'auth_type' => 'password',
            'ssh_password' => 'login-pass',
            'privilege_mode' => 'auto',
        ], $overrides);
    }

    public function test_show_lists_audited_sites_and_php_fpm_pools(): void
    {
        $this->freezeSecond();
        $server = Server::factory()->create();
        ServerScan::create([
            'server_id' => $server->id,
            'scanned_at' => now(),
            'system_config' => ['ram_total_mb' => 8000, 'ram_used_mb' => 2000],
            'nginx_config' => [
                'installed' => true, 'full_config_read' => true, 'config_files' => 3, 'server_tokens' => 'on',
                'vhosts' => [[
                    'names' => ['<b>shop.example.com</b>'], 'ports' => [443], 'ssl' => true, 'http2' => true,
                    'tls_protocols' => ['TLSv1.2', 'TLSv1.3'], 'weak_tls_protocols' => [], 'headers' => ['strict-transport-security'],
                    'redirects_to_https' => false, 'certificates' => ['/etc/letsencrypt/live/shop/fullchain.pem'], 'file' => '/etc/nginx/sites-enabled/shop',
                ]],
                'certificates' => [['path' => '/etc/letsencrypt/live/shop/fullchain.pem', 'expires_at' => now()->addDays(20)->toIso8601String(), 'sites' => []]],
            ],
            'apache_config' => ['installed' => false],
            'php_config' => [
                'installed' => true, 'version' => '8.3.6', 'ini_source' => 'fpm', 'ini' => ['expose_php' => 'Off'],
                'fpm' => ['pools' => [['name' => 'www', 'pm' => 'dynamic', 'pm.max_children' => '5', 'pm.max_requests' => '0']], 'avg_process_mb' => 50.0, 'total_process_mb' => 250, 'max_children_reached' => 0],
            ],
            'ssh_config' => [],
            'security_config' => [],
        ]);

        $this->actingAs(User::factory()->role('viewer')->create())
            ->get(route('servers.show', $server))
            ->assertOk()
            ->assertSee('&lt;b&gt;shop.example.com&lt;/b&gt;', false)
            ->assertSee('TLS + HTTP/2')
            ->assertSee('20 days left')
            ->assertSee('(never recycled)')
            ->assertSee('Recommended total:');
    }

    public function test_store_requires_root_password_for_su_mode(): void
    {
        $operator = User::factory()->role('operator')->create();

        $response = $this->actingAs($operator)->post(route('servers.store'), $this->storePayload(['privilege_mode' => 'su']));

        $response->assertSessionHasErrors(['privilege_password' => 'The root password is required for the su method.']);
        $this->assertDatabaseCount('servers', 0);
    }

    public function test_store_sudo_reusing_ssh_password_keeps_no_separate_secret(): void
    {
        $operator = User::factory()->role('operator')->create();

        $this->actingAs($operator)->post(route('servers.store'), $this->storePayload([
            'privilege_mode' => 'sudo',
            'sudo_use_ssh_password' => '1',
            'privilege_password' => 'ignored',
        ]));

        $server = Server::sole();
        $this->assertSame('sudo', $server->privilege_mode);
        $this->assertTrue($server->sudo_use_ssh_password);
        $this->assertNull($server->privilege_password);
        $this->assertSame('login-pass', $server->elevationPassword());
    }

    public function test_store_su_mode_encrypts_and_uses_root_password(): void
    {
        $operator = User::factory()->role('operator')->create();

        $this->actingAs($operator)->post(route('servers.store'), $this->storePayload([
            'privilege_mode' => 'su',
            'privilege_password' => 'root-pass',
        ]));

        $server = Server::sole();
        $this->assertSame('root-pass', $server->elevationPassword());
        $this->assertNotSame('root-pass', $server->getRawOriginal('privilege_password'));
    }

    public function test_update_rejects_new_host_without_reentering_ssh_password(): void
    {
        $operator = User::factory()->role('operator')->create();
        $server = Server::factory()->create(['ip_address' => '10.0.0.5']);

        $response = $this->actingAs($operator)
            ->put(route('servers.update', $server), $this->updatePayload($server, ['ip_address' => '198.51.100.9']));

        $response->assertSessionHasErrors(['ssh_password' => 'Host, port or username changed: please re-enter the SSH credentials.']);
        $this->assertSame('10.0.0.5', $server->fresh()->ip_address);
    }

    public function test_update_rejects_new_host_without_reentering_private_key_for_key_auth(): void
    {
        $operator = User::factory()->role('operator')->create();
        $server = Server::factory()->create(['ip_address' => '10.0.0.5', 'auth_type' => 'key', 'ssh_private_key' => 'stored-key']);

        $response = $this->actingAs($operator)
            ->put(route('servers.update', $server), $this->updatePayload($server, ['ip_address' => '198.51.100.9']));

        $response->assertSessionHasErrors(['ssh_private_key' => 'Host, port or username changed: please re-enter the SSH credentials.']);
        $this->assertSame('10.0.0.5', $server->fresh()->ip_address);
    }

    public function test_update_keeping_su_on_the_same_target_reuses_the_stored_root_password(): void
    {
        $operator = User::factory()->role('operator')->create();
        $server = Server::factory()->create(['privilege_mode' => 'su', 'privilege_password' => 'root-pass']);

        $response = $this->actingAs($operator)
            ->put(route('servers.update', $server), $this->updatePayload($server, ['name' => 'renamed']));

        $response->assertSessionHasNoErrors();
        $server->refresh();
        $this->assertSame('renamed', $server->name);
        $this->assertSame('root-pass', $server->privilege_password);
    }

    public function test_scan_is_queued_in_background_and_audited(): void
    {
        Queue::fake([ScanServer::class]);
        $operator = User::factory()->role('operator')->create();
        $server = Server::factory()->create();

        $this->actingAs($operator)->post(route('servers.scan', $server))
            ->assertSessionHas('success', 'Scan started in the background. This page updates automatically when it finishes.');

        Queue::assertPushed(ScanServer::class, fn (ScanServer $job): bool => $job->server->is($server)
            && $job->requestedByUserId === $operator->id
            && $job->trigger === 'manual');
        $this->assertSame('queued', $server->fresh()->scan_state);
        $this->assertDatabaseHas('audit_logs', ['action' => 'server.scan_requested', 'server_id' => $server->id, 'user_id' => $operator->id]);
    }

    public function test_progress_dialog_reopens_after_the_scan_redirect_on_any_page(): void
    {
        Queue::fake([ScanServer::class]);
        $operator = User::factory()->role('operator')->create();
        $server = Server::factory()->create(['name' => 'web-01']);

        $this->actingAs($operator)->from(route('servers.index'))->post(route('servers.scan', $server))
            ->assertRedirect(route('servers.index'))
            ->assertSessionHas('scan_watch', ['url' => route('servers.scan-status', $server), 'name' => 'web-01', 'cancel_url' => route('servers.scan.cancel', $server)]);

        $this->get(route('servers.index'))
            ->assertOk()
            ->assertSee('watchScan('.json_encode(route('servers.scan-status', $server)).', "web-01", '.json_encode(route('servers.scan.cancel', $server)).')', false);
    }

    public function test_scan_button_with_fetch_gets_what_the_dialog_needs_without_a_redirect(): void
    {
        Queue::fake([ScanServer::class]);
        $server = Server::factory()->create(['name' => 'web-01']);

        $this->actingAs(User::factory()->role('operator')->create())
            ->postJson(route('servers.scan', $server))
            ->assertOk()
            ->assertExactJson([
                'queued' => true,
                'message' => 'Scan started in the background. This page updates automatically when it finishes.',
                'watch' => ['url' => route('servers.scan-status', $server), 'name' => 'web-01', 'cancel_url' => route('servers.scan.cancel', $server)],
            ]);

        Queue::assertPushed(ScanServer::class, 1);
    }

    public function test_scan_button_while_a_scan_runs_follows_it_instead_of_queuing_another(): void
    {
        Queue::fake([ScanServer::class]);
        $server = Server::factory()->create(['scan_state' => 'running', 'scan_state_changed_at' => now()]);

        $this->actingAs(User::factory()->role('operator')->create())
            ->postJson(route('servers.scan', $server))
            ->assertOk()
            ->assertJson(['queued' => false, 'message' => 'A scan for this server is already in progress.']);

        Queue::assertNothingPushed();
    }

    public function test_operator_can_cancel_a_running_scan(): void
    {
        $operator = User::factory()->role('operator')->create();
        $server = Server::factory()->create(['scan_state' => 'running', 'scan_state_changed_at' => now(), 'scan_step' => 'logs']);

        $this->actingAs($operator)->from(route('servers.show', $server))->post(route('servers.scan.cancel', $server))
            ->assertRedirect(route('servers.show', $server))
            ->assertSessionHas('success', 'Cancelling the scan: it stops at the next stage, usually within seconds. Nothing from this scan is saved.');

        $this->assertNotNull($server->fresh()->scan_cancel_requested_at);
        $this->assertDatabaseHas('audit_logs', ['action' => 'server.scan_cancel_requested', 'user_id' => $operator->id]);
        $this->getJson(route('servers.scan-status', $server))->assertJson(['in_progress' => true, 'cancel_requested' => true]);
    }

    public function test_cancel_from_the_progress_dialog_answers_with_json(): void
    {
        $server = Server::factory()->create(['scan_state' => 'running', 'scan_state_changed_at' => now()]);

        $this->actingAs(User::factory()->role('operator')->create())
            ->postJson(route('servers.scan.cancel', $server))
            ->assertOk()
            ->assertJson(['result' => 'requested']);
    }

    public function test_cancel_without_a_scan_warns(): void
    {
        $server = Server::factory()->create();

        $this->actingAs(User::factory()->role('operator')->create())->post(route('servers.scan.cancel', $server))
            ->assertSessionHas('warning', 'No scan is queued or running for this server.');
    }

    public function test_viewer_cannot_cancel_a_scan(): void
    {
        $server = Server::factory()->create(['scan_state' => 'running', 'scan_state_changed_at' => now()]);

        $this->actingAs(User::factory()->role('viewer')->create())->post(route('servers.scan.cancel', $server))->assertForbidden();
        $this->assertNull($server->fresh()->scan_cancel_requested_at);
    }

    public function test_scan_status_reports_how_the_last_scan_ended(): void
    {
        $server = Server::factory()->create();
        AuditLog::factory()->create(['action' => 'server.scan_completed', 'server_id' => $server->id]);
        AuditLog::factory()->create(['action' => 'server.scan_cancelled', 'server_id' => $server->id]);

        $this->actingAs(User::factory()->role('viewer')->create())->getJson(route('servers.scan-status', $server))
            ->assertJson(['in_progress' => false, 'last_outcome' => 'cancelled']);
    }

    public function test_fixed_and_accepted_recommendations_are_hidden_behind_a_toggle(): void
    {
        $server = Server::factory()->create();
        ServerRecommendation::factory()->for($server)->create(['title' => 'Open Finding']);
        ServerRecommendation::factory()->for($server)->fixed()->create(['title' => 'Fixed Finding']);
        ServerRecommendation::factory()->for($server)->accepted('App needs PHP 7.4')->create(['title' => 'Accepted Finding']);

        $this->actingAs(User::factory()->role('viewer')->create())->get(route('servers.show', $server))
            ->assertOk()
            ->assertSeeInOrder(['Open Finding', 'Show / hide 1 fixed, 1 accepted', 'resolved-recommendation d-none'], false)
            ->assertSee('Fixed Finding')
            ->assertSee('Accepted Finding')
            ->assertSee('App needs PHP 7.4');
    }

    public function test_viewers_see_no_status_buttons(): void
    {
        $server = Server::factory()->create();
        ServerRecommendation::factory()->for($server)->create();

        $this->actingAs(User::factory()->role('viewer')->create())->get(route('servers.show', $server))
            ->assertOk()
            ->assertDontSee('Mark Fixed')
            ->assertDontSee('Accept as Exception');
    }

    public function test_history_tab_lists_resolved_and_no_longer_detected_findings(): void
    {
        $server = Server::factory()->create();
        RecommendationEvent::factory()->for($server)->create(['title' => 'Enable Firewall', 'created_at' => now()->subHour()]);
        RecommendationEvent::factory()->for($server)->resolvedBy('Budi Operator')->create(['title' => '<b>Hide Nginx Version</b>']);

        $this->actingAs(User::factory()->role('viewer')->create())->get(route('servers.show', $server))
            ->assertOk()
            ->assertSee('Recommendation History')
            ->assertSeeInOrder(['Marked fixed', '&lt;b&gt;Hide Nginx Version&lt;/b&gt;', 'Budi Operator', 'No longer detected', 'Enable Firewall', 'Scan'], false);
    }

    public function test_unreadable_mysql_with_root_access_explains_the_database_login_instead_of_missing_root(): void
    {
        $server = Server::factory()->create();
        ServerScan::create([
            'server_id' => $server->id, 'scanned_at' => now(), 'system_config' => [],
            'privilege_method' => 'sudo', 'incomplete_checks' => ['MySQL/MariaDB settings'],
        ]);

        $this->actingAs(User::factory()->role('viewer')->create())->get(route('servers.show', $server))
            ->assertOk()
            ->assertSee('the scan had root access (via sudo)')
            ->assertSee('/root/.my.cnf')
            ->assertDontSee('The scan ran without root access.');
    }

    public function test_scan_without_root_access_asks_for_sudo_or_su(): void
    {
        $server = Server::factory()->create();
        ServerScan::create([
            'server_id' => $server->id, 'scanned_at' => now(), 'system_config' => [],
            'privilege_method' => 'none', 'incomplete_checks' => ['MySQL/MariaDB settings'],
        ]);

        $this->actingAs(User::factory()->role('viewer')->create())->get(route('servers.show', $server))
            ->assertOk()
            ->assertSee('The scan ran without root access.')
            ->assertDontSee('/root/.my.cnf');
    }

    public function test_server_page_keeps_following_a_running_scan_after_refresh(): void
    {
        $server = Server::factory()->create(['scan_state' => 'running', 'scan_state_changed_at' => now(), 'scan_step' => 'config']);

        $this->actingAs(User::factory()->role('viewer')->create())->get(route('servers.show', $server))
            ->assertOk()
            ->assertSeeInOrder(['watchScan(', json_encode(route('servers.scan-status', $server)), 'null'], false)
            ->assertSee('Auditing full web server configuration &amp; TLS certificates', false)
            ->assertDontSee('Cancel scan</button>', false);
        $this->getJson(route('servers.scan-status', $server))
            ->assertJson(['in_progress' => true, 'scan_state' => 'running', 'scan_step' => 'config']);
    }

    public function test_idle_server_page_does_not_follow_a_scan(): void
    {
        $server = Server::factory()->create();

        $this->actingAs(User::factory()->role('viewer')->create())->get(route('servers.show', $server))
            ->assertOk()
            ->assertDontSee('watchScan("', false);
    }

    public function test_scan_is_not_queued_twice_while_one_is_in_progress(): void
    {
        Queue::fake([ScanServer::class]);
        $operator = User::factory()->role('operator')->create();
        $server = Server::factory()->create(['scan_state' => 'running', 'scan_state_changed_at' => now()]);

        $this->actingAs($operator)->post(route('servers.scan', $server))
            ->assertSessionHas('warning', 'A scan for this server is already in progress.');

        Queue::assertNotPushed(ScanServer::class);
    }

    public function test_viewer_can_poll_scan_status(): void
    {
        $viewer = User::factory()->role('viewer')->create();
        $server = Server::factory()->create(['scan_state' => 'running', 'scan_state_changed_at' => now()]);

        $this->actingAs($viewer)->getJson(route('servers.scan-status', $server))
            ->assertOk()
            ->assertJson(['in_progress' => true, 'scan_state' => 'running']);
    }

    public function test_scan_queued_for_over_a_minute_warns_that_no_queue_worker_is_running(): void
    {
        $viewer = User::factory()->role('viewer')->create();
        $server = Server::factory()->create(['scan_state' => 'queued', 'scan_state_changed_at' => now()->subMinutes(2)]);

        $this->actingAs($viewer)->getJson(route('servers.scan-status', $server))
            ->assertOk()
            ->assertJson(['in_progress' => true, 'waiting_for_worker' => true]);
        $this->get(route('servers.show', $server))
            ->assertOk()
            ->assertSee('php artisan queue:work')
            ->assertDontSee('alert-warning mt-3 mb-0 py-2 fs-12 d-none', false);
    }

    public function test_freshly_queued_scan_does_not_warn_yet(): void
    {
        $viewer = User::factory()->role('viewer')->create();
        $server = Server::factory()->create(['scan_state' => 'queued', 'scan_state_changed_at' => now()->subSeconds(10)]);

        $this->actingAs($viewer)->getJson(route('servers.scan-status', $server))
            ->assertJson(['in_progress' => true, 'waiting_for_worker' => false]);
        $this->get(route('servers.show', $server))
            ->assertSee('alert-warning mt-3 mb-0 py-2 fs-12 d-none', false);
    }

    public function test_running_scan_is_not_waiting_for_the_worker(): void
    {
        $server = Server::factory()->create(['scan_state' => 'running', 'scan_state_changed_at' => now()->subMinutes(5)]);

        $this->assertFalse($server->isWaitingForQueueWorker());
    }

    public function test_terminal_command_is_audited_before_it_runs(): void
    {
        $admin = User::factory()->role('admin')->create();
        $server = Server::factory()->create();
        $this->mock(SshService::class, function (MockInterface $mock): void {
            $mock->shouldReceive('connect')->once();
            $mock->shouldReceive('execute')->once()->with('systemctl restart nginx')->andReturn('');
        });

        $this->actingAs($admin)->postJson(route('servers.terminal', $server), ['command' => 'systemctl restart nginx'])->assertOk();

        $this->assertDatabaseHas('audit_logs', [
            'action' => 'terminal.command',
            'description' => 'systemctl restart nginx',
            'user_id' => $admin->id,
            'server_id' => $server->id,
        ]);
    }

    public function test_ssh_error_meant_for_operators_is_shown_in_the_terminal(): void
    {
        $admin = User::factory()->role('admin')->create();
        $server = Server::factory()->create();
        $this->mock(SshService::class, function (MockInterface $mock): void {
            $mock->shouldReceive('connect')->once()->andThrow(new SshConnectionException('SSH authentication failed for deploy@10.0.0.5:22.'));
        });

        $this->actingAs($admin)->postJson(route('servers.terminal', $server), ['command' => 'uptime'])
            ->assertServerError()
            ->assertJsonPath('error', 'SSH authentication failed for deploy@10.0.0.5:22.');
    }

    public function test_unexpected_terminal_error_is_logged_instead_of_shown(): void
    {
        $admin = User::factory()->role('admin')->create();
        $server = Server::factory()->create();
        $this->mock(SshService::class, function (MockInterface $mock): void {
            $mock->shouldReceive('connect')->once()->andThrow(new RuntimeException('SQLSTATE[HY000] internal detail at /var/www/app'));
        });
        Exceptions::fake();

        $response = $this->actingAs($admin)->postJson(route('servers.terminal', $server), ['command' => 'uptime']);

        $response->assertServerError();
        $this->assertStringNotContainsString('internal detail', $response->json('error'));
        Exceptions::assertReported(RuntimeException::class);
    }

    public function test_terminal_is_rate_limited_per_user(): void
    {
        $admin = User::factory()->role('admin')->create();
        $server = Server::factory()->create();
        $this->mock(SshService::class, function (MockInterface $mock): void {
            $mock->shouldReceive('connect');
            $mock->shouldReceive('execute')->andReturn('ok');
        });

        for ($request = 1; $request <= 30; $request++) {
            $this->actingAs($admin)->postJson(route('servers.terminal', $server), ['command' => 'uptime'])->assertOk();
        }

        $this->actingAs($admin)->postJson(route('servers.terminal', $server), ['command' => 'uptime'])->assertTooManyRequests();
    }

    public function test_operator_cannot_use_the_terminal(): void
    {
        $operator = User::factory()->role('operator')->create();
        $server = Server::factory()->create();
        $this->mock(SshService::class, fn (MockInterface $mock) => $mock->shouldNotReceive('connect'));

        $this->actingAs($operator)->postJson(route('servers.terminal', $server), ['command' => 'uptime'])->assertForbidden();

        $this->assertDatabaseMissing('audit_logs', ['action' => 'terminal.command']);
        $this->assertDatabaseHas('audit_logs', ['action' => 'security.access_denied', 'user_id' => $operator->id]);
    }

    public function test_terminal_audit_masks_secrets_typed_in_the_command(): void
    {
        $admin = User::factory()->role('admin')->create();
        $server = Server::factory()->create();
        $this->mock(SshService::class, function (MockInterface $mock): void {
            $mock->shouldReceive('connect')->once();
            $mock->shouldReceive('execute')->once()->with('mysql -uroot -pS3cretPw -e "show databases"')->andReturn('');
        });

        $this->actingAs($admin)->postJson(route('servers.terminal', $server), ['command' => 'mysql -uroot -pS3cretPw -e "show databases"'])->assertOk();

        $log = AuditLog::where('action', 'terminal.command')->sole();
        $this->assertStringNotContainsString('S3cretPw', $log->description);
        $this->assertNull($log->metadata, 'The command is stored once, in the description.');
    }

    public function test_host_key_mismatch_in_the_terminal_is_audited_and_alerted(): void
    {
        Mail::fake();
        config(['monitoring.alerts.mail_to' => ['ops@example.com']]);
        $admin = User::factory()->role('admin')->create();
        $server = Server::factory()->create();
        $this->mock(SshService::class, fn (MockInterface $mock) => $mock->shouldReceive('connect')
            ->andThrow(new HostKeyMismatchException('10.0.0.5:22', 'SHA256:old', 'SHA256:new')));

        $this->actingAs($admin)->postJson(route('servers.terminal', $server), ['command' => 'uptime'])->assertServerError();

        $this->assertDatabaseHas('audit_logs', ['action' => 'security.host_key_mismatch', 'server_id' => $server->id]);
        Mail::assertSent(ServerAlertMail::class, fn (ServerAlertMail $mail): bool => $mail->title === 'SSH host key CHANGED');
    }

    public function test_host_key_seen_in_the_pre_save_test_is_pinned_on_store(): void
    {
        $operator = User::factory()->role('operator')->create();
        $this->mock(SshService::class, fn (MockInterface $mock) => $mock->shouldReceive('testCredentials')->once()->andReturn([
            'success' => true, 'message' => 'ok', 'os' => 'Linux', 'uptime' => 'up',
            'host_key' => ['algorithm' => 'ssh-ed25519', 'fingerprint' => 'SHA256:testedKey'],
        ]));

        $this->actingAs($operator)->postJson(route('servers.test-raw-connection'), $this->storePayload())->assertOk();
        $this->post(route('servers.store'), $this->storePayload())->assertRedirect();

        $server = Server::sole();
        $this->assertSame('SHA256:testedKey', $server->ssh_host_key_fingerprint);
        $this->assertSame('ssh-ed25519', $server->ssh_host_key_algorithm);
    }

    public function test_host_key_from_a_test_of_another_host_is_not_pinned(): void
    {
        $operator = User::factory()->role('operator')->create();
        $this->mock(SshService::class, fn (MockInterface $mock) => $mock->shouldReceive('testCredentials')->andReturn([
            'success' => true, 'message' => 'ok', 'host_key' => ['algorithm' => 'ssh-ed25519', 'fingerprint' => 'SHA256:otherHost'],
        ]));

        $this->actingAs($operator)->postJson(route('servers.test-raw-connection'), $this->storePayload(['ip_address' => '10.9.9.9']))->assertOk();
        $this->post(route('servers.store'), $this->storePayload(['ip_address' => '10.0.0.5']))->assertRedirect();

        $this->assertNull(Server::sole()->ssh_host_key_fingerprint);
    }

    public function test_admin_can_replace_the_host_key_with_a_known_fingerprint(): void
    {
        $admin = User::factory()->role('admin')->create();
        $server = Server::factory()->create(['ssh_host_key_algorithm' => 'ssh-ed25519', 'ssh_host_key_fingerprint' => 'SHA256:old']);
        $fingerprint = 'SHA256:'.str_repeat('A', 43);

        $this->actingAs($admin)->post(route('servers.reset-host-key', $server), ['expected_fingerprint' => $fingerprint])
            ->assertSessionHasNoErrors();

        $this->assertSame($fingerprint, $server->fresh()->ssh_host_key_fingerprint);
        $this->assertNotNull($server->fresh()->ssh_host_key_trusted_at);
    }

    public function test_reset_host_key_rejects_a_malformed_fingerprint(): void
    {
        $admin = User::factory()->role('admin')->create();
        $server = Server::factory()->create(['ssh_host_key_fingerprint' => 'SHA256:old']);

        $this->actingAs($admin)->post(route('servers.reset-host-key', $server), ['expected_fingerprint' => 'not-a-fingerprint'])
            ->assertSessionHasErrors('expected_fingerprint');

        $this->assertSame('SHA256:old', $server->fresh()->ssh_host_key_fingerprint);
    }

    #[TestWith(['127.0.0.1'])]
    #[TestWith(['169.254.169.254'])]
    #[TestWith(['localhost'])]
    #[TestWith(['mysql'])]
    #[TestWith(['::1'])]
    #[TestWith(['udp://10.0.0.5'])]
    public function test_connection_test_refuses_internal_targets(string $host): void
    {
        $operator = User::factory()->role('operator')->create();
        $this->mock(SshService::class, fn (MockInterface $mock) => $mock->shouldNotReceive('testCredentials'));

        $this->actingAs($operator)->postJson(route('servers.test-raw-connection'), $this->storePayload(['ip_address' => $host]))
            ->assertUnprocessable()
            ->assertJsonValidationErrors('ip_address');
    }

    public function test_scan_requests_are_rate_limited_per_user(): void
    {
        Queue::fake();
        $operator = User::factory()->role('operator')->create();
        $server = Server::factory()->create();

        for ($request = 1; $request <= 10; $request++) {
            $this->actingAs($operator)->postJson(route('servers.scan.cancel', $server))->assertOk();
        }

        $this->actingAs($operator)->postJson(route('servers.scan', $server))->assertTooManyRequests();
        $this->assertDatabaseHas('audit_logs', ['action' => 'security.rate_limited', 'user_id' => $operator->id]);
    }

    public function test_store_rejects_markup_in_ssh_username(): void
    {
        $operator = User::factory()->role('operator')->create();

        $response = $this->actingAs($operator)
            ->post(route('servers.store'), $this->storePayload(['ssh_username' => '<img src=x onerror=alert(1)>']));

        $response->assertSessionHasErrors(['ssh_username' => 'The SSH username may only contain letters, numbers, dots, dashes, underscores and @.']);
        $this->assertDatabaseCount('servers', 0);
    }

    public function test_store_accepts_common_login_name_formats(): void
    {
        $operator = User::factory()->role('operator')->create();

        foreach (['deploy', 'first.last', 'svc-web_01', 'ops@corp.example', 'machine$'] as $index => $username) {
            $this->actingAs($operator)
                ->post(route('servers.store'), $this->storePayload(['name' => "web-{$index}", 'ssh_username' => $username]))
                ->assertSessionHasNoErrors();
        }

        $this->assertDatabaseCount('servers', 5);
    }

    public function test_update_audit_lists_changed_secrets_without_their_values(): void
    {
        $operator = User::factory()->role('operator')->create();
        $server = Server::factory()->create();

        $this->actingAs($operator)->put(route('servers.update', $server), $this->updatePayload($server, [
            'name' => 'renamed',
            'ssh_password' => 'Sup3r-Secret-Value',
        ]));

        $log = AuditLog::where('action', 'server.updated')->sole();
        $this->assertSame(['name'], $log->metadata['changed_fields']);
        $this->assertSame(['ssh_password'], $log->metadata['changed_secrets']);
        $this->assertStringNotContainsString('Sup3r-Secret-Value', json_encode($log->getAttributes()));
    }

    public function test_update_to_new_host_forgets_trusted_host_key(): void
    {
        $operator = User::factory()->role('operator')->create();
        $server = Server::factory()->create(['ip_address' => '10.0.0.5', 'ssh_host_key_fingerprint' => 'SHA256:old']);

        $this->actingAs($operator)->put(route('servers.update', $server), $this->updatePayload($server, [
            'ip_address' => '10.0.0.6',
            'ssh_password' => 'new-pass',
        ]))->assertRedirect(route('servers.show', $server));

        $this->assertNull($server->fresh()->ssh_host_key_fingerprint);
    }

    public function test_admin_can_reset_trusted_host_key(): void
    {
        $admin = User::factory()->create();
        $server = Server::factory()->create(['ssh_host_key_fingerprint' => 'SHA256:old']);

        $this->actingAs($admin)->post(route('servers.reset-host-key', $server))->assertRedirect();

        $this->assertNull($server->fresh()->ssh_host_key_fingerprint);
    }

    public function test_operator_cannot_reset_trusted_host_key(): void
    {
        $operator = User::factory()->role('operator')->create();
        $server = Server::factory()->create(['ssh_host_key_fingerprint' => 'SHA256:old']);

        $this->actingAs($operator)->post(route('servers.reset-host-key', $server))->assertForbidden();

        $this->assertSame('SHA256:old', $server->fresh()->ssh_host_key_fingerprint);
    }

    public function test_update_switching_from_sudo_to_su_does_not_reuse_stored_sudo_password(): void
    {
        $operator = User::factory()->role('operator')->create();
        $server = Server::factory()->create([
            'privilege_mode' => 'sudo',
            'sudo_use_ssh_password' => false,
            'privilege_password' => 'sudo-pass',
        ]);

        $response = $this->actingAs($operator)
            ->put(route('servers.update', $server), $this->updatePayload($server, ['privilege_mode' => 'su']));

        $response->assertSessionHasErrors(['privilege_password' => 'The root password is required for the su method.']);
        $this->assertSame('sudo', $server->fresh()->privilege_mode);
    }

    public function test_connection_test_from_edit_form_uses_stored_secrets_for_same_target(): void
    {
        $operator = User::factory()->role('operator')->create();
        $server = Server::factory()->create(['ip_address' => '10.0.0.5', 'ssh_password' => 'stored-pass']);
        $this->mock(SshService::class)->shouldReceive('testCredentials')->once()
            ->withArgs(fn (array $params): bool => $params['ssh_password'] === 'stored-pass')
            ->andReturn(['success' => true, 'message' => 'ok']);

        $this->actingAs($operator)
            ->postJson(route('servers.test-raw-connection'), $this->updatePayload($server, ['server_id' => $server->id]))
            ->assertOk();
    }

    public function test_connection_test_never_sends_stored_secrets_to_a_different_host(): void
    {
        $operator = User::factory()->role('operator')->create();
        $server = Server::factory()->create(['ip_address' => '10.0.0.5', 'ssh_password' => 'stored-pass']);
        $this->mock(SshService::class)->shouldReceive('testCredentials')->once()
            ->withArgs(fn (array $params): bool => empty($params['ssh_password']))
            ->andReturn(['success' => false, 'message' => 'auth failed']);

        $this->actingAs($operator)
            ->postJson(route('servers.test-raw-connection'), $this->updatePayload($server, [
                'server_id' => $server->id,
                'ip_address' => '198.51.100.9',
            ]))
            ->assertOk();
    }

    public function test_moving_a_server_with_key_auth_discards_the_stored_password(): void
    {
        $operator = User::factory()->role('operator')->create();
        $server = Server::factory()->create(['ip_address' => '10.0.0.5', 'auth_type' => 'password', 'ssh_password' => 'stored-pass']);

        $this->actingAs($operator)
            ->put(route('servers.update', $server), $this->updatePayload($server, [
                'ip_address' => '198.51.100.9',
                'auth_type' => 'key',
                'ssh_private_key' => 'attacker-key',
            ]))
            ->assertSessionHasNoErrors();

        $server->refresh();
        $this->assertSame('198.51.100.9', $server->ip_address);
        $this->assertNull($server->ssh_password);
    }

    public function test_switching_login_method_requires_the_new_methods_secret(): void
    {
        $operator = User::factory()->role('operator')->create();
        $server = Server::factory()->create(['auth_type' => 'key', 'ssh_private_key' => 'stored-key', 'ssh_password' => 'old-pass']);

        $response = $this->actingAs($operator)
            ->put(route('servers.update', $server), $this->updatePayload($server, ['auth_type' => 'password']));

        $response->assertSessionHasErrors(['ssh_password' => 'Login method changed: please enter the credentials for the new method.']);
        $this->assertSame('key', $server->fresh()->auth_type);
    }

    public function test_switching_login_method_drops_the_other_methods_stored_secret(): void
    {
        $operator = User::factory()->role('operator')->create();
        $server = Server::factory()->create(['auth_type' => 'password', 'ssh_password' => 'stored-pass']);

        $this->actingAs($operator)
            ->put(route('servers.update', $server), $this->updatePayload($server, ['auth_type' => 'key', 'ssh_private_key' => 'new-key']))
            ->assertSessionHasNoErrors();

        $server->refresh();
        $this->assertSame('new-key', $server->ssh_private_key);
        $this->assertNull($server->ssh_password);
    }

    public function test_connection_test_does_not_offer_a_stored_password_to_a_key_auth_server(): void
    {
        $operator = User::factory()->role('operator')->create();
        $server = Server::factory()->create(['ip_address' => '10.0.0.5', 'auth_type' => 'key', 'ssh_private_key' => 'stored-key', 'ssh_password' => 'leftover-pass']);
        $this->mock(SshService::class)->shouldReceive('testCredentials')->once()
            ->withArgs(fn (array $params): bool => empty($params['ssh_password']) && empty($params['ssh_private_key']))
            ->andReturn(['success' => false, 'message' => 'auth failed']);

        $this->actingAs($operator)
            ->postJson(route('servers.test-raw-connection'), $this->updatePayload($server, ['server_id' => $server->id, 'auth_type' => 'password']))
            ->assertOk();
    }

    public function test_failed_server_form_does_not_put_credentials_into_the_session(): void
    {
        $operator = User::factory()->role('operator')->create();

        $this->actingAs($operator)
            ->post(route('servers.store'), $this->storePayload([
                'auth_type' => 'key',
                'ssh_private_key' => 'PRIVATE-KEY-MATERIAL',
                'ssh_key_passphrase' => 'key-passphrase',
                'privilege_mode' => 'su',
            ]))
            ->assertSessionHasErrors('privilege_password');

        $this->assertSame('web-01', session()->getOldInput('name'));
        foreach (['ssh_password', 'ssh_private_key', 'ssh_key_passphrase', 'privilege_password'] as $secretField) {
            $this->assertNull(session()->getOldInput($secretField), "{$secretField} was flashed to the session");
        }
    }

    public function test_store_rejects_angle_brackets_in_server_name(): void
    {
        $operator = User::factory()->role('operator')->create();

        $this->actingAs($operator)
            ->post(route('servers.store'), $this->storePayload(['name' => 'Web01<img src=x onerror=alert(1)>']))
            ->assertSessionHasErrors(['name' => 'The name field format is invalid.']);
    }

    public function test_raw_log_text_is_hidden_from_viewers(): void
    {
        $viewer = User::factory()->role('viewer')->create();
        $operator = User::factory()->role('operator')->create();
        $server = Server::factory()->create();
        ServerLog::factory()->for($server)->create(['log_type' => 'auth', 'raw_tail' => 'sudo: COMMAND=/usr/bin/visible-only-to-operators']);

        $this->actingAs($viewer)->get(route('servers.show', $server))
            ->assertOk()
            ->assertDontSee('visible-only-to-operators')
            ->assertSee('The raw log text is shown to operators and admins only.');

        $this->actingAs($operator)->get(route('servers.show', $server))
            ->assertOk()
            ->assertSee('visible-only-to-operators');
    }

    public function test_update_with_blank_secret_fields_keeps_stored_key_and_passphrase(): void
    {
        $operator = User::factory()->role('operator')->create();
        $server = Server::factory()->withKey()->create();

        $this->actingAs($operator)
            ->put(route('servers.update', $server), $this->updatePayload($server, ['name' => 'renamed']))
            ->assertRedirect(route('servers.show', $server));

        $server->refresh();
        $this->assertSame('renamed', $server->name);
        $this->assertSame('dummy-private-key', $server->ssh_private_key);
        $this->assertSame('original-passphrase', $server->ssh_key_passphrase);
    }

    public function test_new_private_key_without_passphrase_clears_old_passphrase(): void
    {
        $operator = User::factory()->role('operator')->create();
        $server = Server::factory()->withKey()->create();

        $this->actingAs($operator)
            ->put(route('servers.update', $server), $this->updatePayload($server, ['ssh_private_key' => 'replacement-key']))
            ->assertRedirect(route('servers.show', $server));

        $server->refresh();
        $this->assertSame('replacement-key', $server->ssh_private_key);
        $this->assertNull($server->ssh_key_passphrase);
    }

    public function test_store_rejects_server_name_containing_a_line_break(): void
    {
        $operator = User::factory()->role('operator')->create();

        $response = $this->actingAs($operator)->post(route('servers.store'), [
            'name' => "web\nrm -rf /",
            'ip_address' => '10.0.0.5',
            'ssh_port' => 22,
            'ssh_username' => 'root',
            'auth_type' => 'password',
            'ssh_password' => 'secret',
        ]);

        $response->assertSessionHasErrors(['name' => 'The name field format is invalid.']);
        $this->assertDatabaseCount('servers', 0);
    }
}
