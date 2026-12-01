<?php

namespace Tests\Feature\Jobs;

use App\Exceptions\HostKeyMismatchException;
use App\Exceptions\ScanCancelledException;
use App\Exceptions\SshConnectionException;
use App\Jobs\ScanServer;
use App\Mail\ServerAlertMail;
use App\Models\AuditLog;
use App\Models\Server;
use App\Models\ServerRecommendation;
use App\Models\ServerScan;
use App\Models\User;
use App\Services\ServerScannerService;
use Exception;
use Illuminate\Foundation\Testing\LazilyRefreshDatabase;
use Illuminate\Support\Facades\Exceptions;
use Illuminate\Support\Facades\Mail;
use Mockery\MockInterface;
use Tests\TestCase;

class ScanServerTest extends TestCase
{
    use LazilyRefreshDatabase;

    public function test_successful_scan_is_audited_for_requesting_user_and_clears_scan_state(): void
    {
        $user = User::factory()->create(['name' => 'Budi']);
        $server = Server::factory()->create();
        $server->markScanState('queued');
        $scan = new ServerScan(['performance_score' => 90, 'security_score' => 70, 'privilege_method' => 'sudo']);
        $this->mock(ServerScannerService::class, fn (MockInterface $mock) => $mock->shouldReceive('scan')->once()->andReturnUsing(function (Server $scanned) use ($scan): ServerScan {
            $scanned->markScanStep('logs');

            return $scan;
        }));

        ScanServer::dispatchSync($server, $user->id, 'manual');

        $log = AuditLog::sole();
        $this->assertSame('server.scan_completed', $log->action);
        $this->assertSame('Budi', $log->user_name);
        $this->assertSame(['trigger' => 'manual', 'performance_score' => 90, 'security_score' => 70, 'root_access' => 'sudo', 'duration_seconds' => 0], $log->metadata);
        $this->assertNull($server->fresh()->scan_state);
        $this->assertNull($server->fresh()->scan_step, 'A finished scan must not leave a stage behind.');
    }

    public function test_failed_scan_is_audited_and_clears_scan_state(): void
    {
        $server = Server::factory()->create();
        $this->mock(ServerScannerService::class, fn (MockInterface $mock) => $mock->shouldReceive('scan')->andThrow(new SshConnectionException('Connection timed out')));

        ScanServer::dispatchSync($server, null, 'initial');

        $log = AuditLog::sole();
        $this->assertSame('server.scan_failed', $log->action);
        $this->assertStringContainsString('Connection timed out', $log->description);
        $this->assertNull($log->user_id);
        $this->assertFalse($server->fresh()->isScanInProgress());
    }

    public function test_internal_error_details_are_logged_not_stored_or_alerted(): void
    {
        Mail::fake();
        Exceptions::fake();
        config(['monitoring.alerts.mail_to' => ['ops@example.com']]);
        $server = Server::factory()->create(['status' => 'online']);
        $this->mock(ServerScannerService::class, fn (MockInterface $mock) => $mock->shouldReceive('scan')
            ->andThrow(new Exception('SQLSTATE[23000]: secret detail at /var/www/html')));

        ScanServer::dispatchSync($server);

        $this->assertStringNotContainsString('secret detail', AuditLog::sole()->description);
        Mail::assertSent(ServerAlertMail::class, fn (ServerAlertMail $mail): bool => ! str_contains(implode(' ', $mail->lines), 'secret detail'));
        Exceptions::assertReported(Exception::class);
    }

    public function test_cancelled_scan_is_audited_without_alerts_and_clears_scan_state(): void
    {
        Mail::fake();
        config(['monitoring.alerts.mail_to' => ['ops@example.com']]);
        $server = Server::factory()->create(['status' => 'online', 'scan_cancel_requested_at' => now()]);
        $this->mock(ServerScannerService::class, fn (MockInterface $mock) => $mock->shouldReceive('scan')->andThrow(new ScanCancelledException('security')));

        ScanServer::dispatchSync($server, null, 'manual');

        $log = AuditLog::sole();
        $this->assertSame('server.scan_cancelled', $log->action);
        $this->assertSame('Scan cancelled (manual) before: Checking SSH, firewall & security updates', $log->description);
        $this->assertSame('security', $log->metadata['stage']);
        $server->refresh();
        $this->assertNull($server->scan_state);
        $this->assertNull($server->scan_cancel_requested_at);
        $this->assertSame('online', $server->status);
        Mail::assertNothingSent();
    }

    public function test_changed_host_key_is_recorded_as_security_event(): void
    {
        $server = Server::factory()->create();
        $this->mock(ServerScannerService::class, fn (MockInterface $mock) => $mock->shouldReceive('scan')
            ->andThrow(new HostKeyMismatchException('10.0.0.5:22', 'SHA256:old', 'SHA256:new')));

        ScanServer::dispatchSync($server);

        $log = AuditLog::sole();
        $this->assertSame('security.host_key_mismatch', $log->action);
        $this->assertSame(['expected' => 'SHA256:old', 'actual' => 'SHA256:new'], $log->metadata);
    }

    public function test_changed_host_key_sends_one_alert(): void
    {
        Mail::fake();
        config(['monitoring.alerts.mail_to' => ['ops@example.com']]);
        $server = Server::factory()->create();
        $this->mock(ServerScannerService::class, fn (MockInterface $mock) => $mock->shouldReceive('scan')
            ->andThrow(new HostKeyMismatchException('10.0.0.5:22', 'SHA256:old', 'SHA256:new')));

        ScanServer::dispatchSync($server);

        Mail::assertSent(ServerAlertMail::class, 1);
        Mail::assertSent(ServerAlertMail::class, fn (ServerAlertMail $mail): bool => $mail->title === 'SSH host key CHANGED'
            && str_contains($mail->lines[0], 'SHA256:new'));
    }

    public function test_alerts_only_on_critical_issues_first_found_by_this_scan(): void
    {
        Mail::fake();
        config(['monitoring.alerts.mail_to' => ['ops@example.com']]);
        $server = Server::factory()->create(['name' => 'web-01']);
        ServerRecommendation::create(['server_id' => $server->id, 'category' => 'security', 'severity' => 'critical',
            'title' => 'Known issue', 'description' => 'x'])
            ->forceFill(['created_at' => now()->subDay()])->save();
        $this->mock(ServerScannerService::class, fn (MockInterface $mock) => $mock->shouldReceive('scan')->andReturnUsing(function (Server $server) {
            ServerRecommendation::create(['server_id' => $server->id, 'category' => 'security', 'severity' => 'critical',
                'title' => 'Enable Firewall', 'description' => 'x']);

            return new ServerScan(['performance_score' => 80, 'security_score' => 40]);
        }));

        ScanServer::dispatchSync($server);

        Mail::assertSent(ServerAlertMail::class, fn (ServerAlertMail $mail): bool => $mail->title === '1 new critical issue(s) on web-01'
            && $mail->lines === ['Enable Firewall']);
    }

    public function test_unreachable_alert_is_sent_once_not_on_every_failed_scan(): void
    {
        Mail::fake();
        config(['monitoring.alerts.mail_to' => ['ops@example.com']]);
        $wasOnline = Server::factory()->create(['status' => 'online']);
        $alreadyDown = Server::factory()->create(['status' => 'error']);
        $this->mock(ServerScannerService::class, fn (MockInterface $mock) => $mock->shouldReceive('scan')->andThrow(new Exception('Connection refused')));

        ScanServer::dispatchSync($wasOnline);
        ScanServer::dispatchSync($alreadyDown);

        Mail::assertSent(ServerAlertMail::class, 1);
        Mail::assertSent(ServerAlertMail::class, fn (ServerAlertMail $mail): bool => str_contains($mail->title, $wasOnline->name));
    }

    public function test_stale_scan_state_does_not_block_new_scans(): void
    {
        $server = Server::factory()->create(['scan_state' => 'running', 'scan_state_changed_at' => now()->subHours(2)]);

        $this->assertFalse($server->isScanInProgress());
    }
}
