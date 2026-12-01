<?php

namespace Tests\Feature\Services;

use App\Mail\ServerAlertMail;
use App\Services\AuditLogger;
use Illuminate\Foundation\Testing\LazilyRefreshDatabase;
use Illuminate\Support\Facades\Mail;
use Tests\TestCase;

class AuditLoggerTest extends TestCase
{
    use LazilyRefreshDatabase;

    protected function setUp(): void
    {
        parent::setUp();

        Mail::fake();
        config(['monitoring.alerts.mail_to' => ['ops@example.com']]);
    }

    public function test_security_actions_raise_an_alert(): void
    {
        app(AuditLogger::class)->log('auth.2fa_disabled', 'Disabled two-factor authentication');

        Mail::assertSent(ServerAlertMail::class, fn (ServerAlertMail $mail): bool => $mail->title === 'Two-factor authentication was disabled'
            && $mail->lines[0] === 'Disabled two-factor authentication');
    }

    public function test_new_admin_and_promotion_to_admin_raise_an_alert(): void
    {
        $audit = app(AuditLogger::class);

        $audit->log('user.created', 'Created user a@example.com (admin)', metadata: ['role' => 'admin']);
        $audit->log('user.updated', 'Updated user b@example.com', metadata: ['role' => ['from' => 'viewer', 'to' => 'admin']]);
        $audit->log('user.created', 'Created user c@example.com (viewer)', metadata: ['role' => 'viewer']);

        Mail::assertSent(ServerAlertMail::class, 2);
        Mail::assertSent(ServerAlertMail::class, fn (ServerAlertMail $mail): bool => $mail->title === 'A new admin account was created');
        Mail::assertSent(ServerAlertMail::class, fn (ServerAlertMail $mail): bool => $mail->title === 'An account was promoted to admin');
    }

    public function test_failed_login_burst_alerts_once_per_window(): void
    {
        $audit = app(AuditLogger::class);

        for ($attempt = 1; $attempt < AuditLogger::FAILED_LOGIN_ALERT_THRESHOLD; $attempt++) {
            $audit->log('auth.login_failed', "Failed login for 'admin'", metadata: ['username' => 'admin']);
        }
        Mail::assertNothingSent();

        $audit->log('auth.login_failed', "Failed login for 'admin'", metadata: ['username' => 'admin']);
        $audit->log('auth.login_failed', "Failed login for 'admin'", metadata: ['username' => 'admin']);

        Mail::assertSent(ServerAlertMail::class, 1);
        Mail::assertSent(ServerAlertMail::class, fn (ServerAlertMail $mail): bool => $mail->title === 'Repeated failed sign-ins for "admin"');
    }

    public function test_routine_actions_do_not_alert(): void
    {
        app(AuditLogger::class)->log('auth.login', 'Signed in');

        Mail::assertNothingSent();
    }
}
