<?php

namespace App\Console\Commands;

use App\Services\AlertNotifier;
use Illuminate\Console\Attributes\Description;
use Illuminate\Console\Attributes\Signature;
use Illuminate\Console\Command;

#[Signature('alerts:test')]
#[Description('Send a test alert to every configured channel (e-mail, Telegram)')]
class SendTestAlert extends Command
{
    /**
     * Execute the console command.
     */
    public function handle(AlertNotifier $notifier): int
    {
        if (! $notifier->isConfigured()) {
            $this->warn('No alert channel is configured. Set ALERT_MAIL_TO and/or ALERT_TELEGRAM_BOT_TOKEN + ALERT_TELEGRAM_CHAT_ID in .env.');

            return self::FAILURE;
        }

        $result = $notifier->send('Test alert', ['Alerts are configured correctly.']);

        $label = fn (?bool $sent): string => match ($sent) {
            true => 'sent',
            false => 'FAILED (see storage/logs/laravel.log)',
            null => 'not configured',
        };

        $this->line('E-mail:   '.$label($result['mail']));
        $this->line('Telegram: '.$label($result['telegram']));

        return in_array(false, $result, true) ? self::FAILURE : self::SUCCESS;
    }
}
