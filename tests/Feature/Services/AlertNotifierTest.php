<?php

namespace Tests\Feature\Services;

use App\Mail\ServerAlertMail;
use App\Services\AlertNotifier;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Mail;
use Tests\TestCase;

class AlertNotifierTest extends TestCase
{
    protected const TELEGRAM_URL = 'https://api.telegram.org/botTEST-TOKEN/sendMessage';

    protected function setUp(): void
    {
        parent::setUp();

        Http::preventStrayRequests();
    }

    public function test_sends_to_both_configured_channels(): void
    {
        Mail::fake();
        Http::fake([self::TELEGRAM_URL => Http::response(['ok' => true])]);
        config([
            'monitoring.alerts.mail_to' => ['ops@example.com'],
            'monitoring.alerts.telegram' => ['bot_token' => 'TEST-TOKEN', 'chat_id' => '-100123'],
        ]);

        $result = app(AlertNotifier::class)->send('Server unreachable: web-01', ['Connection timed out']);

        $this->assertSame(['mail' => true, 'telegram' => true], $result);
        Mail::assertSent(ServerAlertMail::class, fn (ServerAlertMail $mail): bool => $mail->hasTo('ops@example.com')
            && $mail->title === 'Server unreachable: web-01');
        Http::assertSent(fn (Request $request): bool => $request->url() === self::TELEGRAM_URL
            && $request['chat_id'] === '-100123'
            && str_contains($request['text'], '• Connection timed out'));
    }

    public function test_unconfigured_channels_are_skipped(): void
    {
        Mail::fake();
        config(['monitoring.alerts.mail_to' => [], 'monitoring.alerts.telegram' => ['bot_token' => null, 'chat_id' => null]]);

        $result = app(AlertNotifier::class)->send('Anything', ['line']);

        $this->assertSame(['mail' => null, 'telegram' => null], $result);
        Mail::assertNothingSent();
        Http::assertNothingSent();
    }

    public function test_telegram_failure_is_reported_without_throwing(): void
    {
        Http::fake([self::TELEGRAM_URL => Http::response(['ok' => false, 'description' => 'chat not found'], 400)]);
        config(['monitoring.alerts.mail_to' => [], 'monitoring.alerts.telegram' => ['bot_token' => 'TEST-TOKEN', 'chat_id' => 'wrong']]);

        $result = app(AlertNotifier::class)->send('Anything', ['line']);

        $this->assertFalse($result['telegram']);
    }

    public function test_connection_error_is_logged_without_the_bot_token(): void
    {
        Http::fake([self::TELEGRAM_URL => fn () => throw new ConnectionException('cURL error 6: Could not resolve host for '.self::TELEGRAM_URL)]);
        config(['monitoring.alerts.mail_to' => [], 'monitoring.alerts.telegram' => ['bot_token' => 'TEST-TOKEN', 'chat_id' => '-100123']]);
        Log::spy();

        $result = app(AlertNotifier::class)->send('Anything', ['line']);

        $this->assertFalse($result['telegram']);
        Log::shouldHaveReceived('warning')->once()->withArgs(fn (string $message): bool => str_contains($message, 'bot[redacted]/sendMessage')
            && ! str_contains($message, 'TEST-TOKEN'));
    }
}
