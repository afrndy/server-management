<?php

namespace App\Services;

use App\Mail\ServerAlertMail;
use App\Models\Server;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Mail;
use Throwable;

/**
 * Sends alerts to the channels configured in config/monitoring.php (email, Telegram).
 * Delivery problems are logged, never thrown: an alert must not break a scan.
 */
class AlertNotifier
{
    public function isConfigured(): bool
    {
        return $this->mailRecipients() !== [] || $this->telegramConfigured();
    }

    /**
     * @param  array<int, string>  $lines
     * @return array{mail: bool|null, telegram: bool|null} null = channel not configured
     */
    public function send(string $title, array $lines, ?Server $server = null): array
    {
        $url = $server ? route('servers.show', $server) : null;

        return [
            'mail' => $this->sendMail($title, $lines, $url),
            'telegram' => $this->sendTelegram($title, $lines, $url),
        ];
    }

    /**
     * @param  array<int, string>  $lines
     */
    protected function sendMail(string $title, array $lines, ?string $url): ?bool
    {
        $recipients = $this->mailRecipients();
        if ($recipients === []) {
            return null;
        }

        try {
            Mail::to($recipients)->send(new ServerAlertMail($title, $lines, $url));

            return true;
        } catch (Throwable $e) {
            Log::warning('Alert e-mail failed: '.$e->getMessage());

            return false;
        }
    }

    /**
     * @param  array<int, string>  $lines
     */
    protected function sendTelegram(string $title, array $lines, ?string $url): ?bool
    {
        if (! $this->telegramConfigured()) {
            return null;
        }

        $text = $title."\n\n".implode("\n", array_map(fn (string $line): string => '• '.$line, $lines))
            .($url ? "\n\n".$url : '');

        try {
            $response = Http::timeout(10)->asJson()->post(
                'https://api.telegram.org/bot'.config('monitoring.alerts.telegram.bot_token').'/sendMessage',
                [
                    'chat_id' => config('monitoring.alerts.telegram.chat_id'),
                    // Plain text on purpose: server names and log lines are not escaped for Markdown/HTML.
                    'text' => mb_substr($text, 0, 4000),
                    'disable_web_page_preview' => true,
                ]
            );

            if ($response->failed()) {
                Log::warning('Alert Telegram message failed: HTTP '.$response->status().' '.$response->body());

                return false;
            }

            return true;
        } catch (Throwable $e) {
            Log::warning('Alert Telegram message failed: '.$this->withoutBotToken($e->getMessage()));

            return false;
        }
    }

    /**
     * Transport errors quote the request URL, and the bot token is part of its path.
     */
    protected function withoutBotToken(string $message): string
    {
        $token = (string) config('monitoring.alerts.telegram.bot_token');

        return $token === '' ? $message : str_replace($token, '[redacted]', $message);
    }

    /**
     * @return array<int, string>
     */
    protected function mailRecipients(): array
    {
        return array_values(array_filter((array) config('monitoring.alerts.mail_to')));
    }

    protected function telegramConfigured(): bool
    {
        return filled(config('monitoring.alerts.telegram.bot_token'))
            && filled(config('monitoring.alerts.telegram.chat_id'));
    }
}
