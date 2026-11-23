<?php

return [

    /*
    |--------------------------------------------------------------------------
    | Scheduled Scans
    |--------------------------------------------------------------------------
    |
    | Every server is scanned automatically on this cron schedule (requires
    | `php artisan schedule:work` and `php artisan queue:work`; start-app.bat
    | launches both).
    |
    */

    'scheduled_scans' => [
        'enabled' => (bool) env('SCHEDULED_SCANS_ENABLED', true),
        'cron' => env('SCHEDULED_SCANS_CRON', '0 2 * * *'),
    ],

    /*
    |--------------------------------------------------------------------------
    | Database Scanning
    |--------------------------------------------------------------------------
    |
    | When off, scans skip MySQL/MariaDB, PostgreSQL and Redis entirely: no
    | settings are read, no database checks run and database logs are not read.
    |
    */

    'scan_databases' => (bool) env('SCAN_DATABASES', false),

    /*
    |--------------------------------------------------------------------------
    | Scan History Retention
    |--------------------------------------------------------------------------
    |
    | Scans older than this are deleted daily. The latest scan of every server
    | is always kept. Bulky raw command output is dropped earlier.
    |
    */

    'retention' => [
        'scan_days' => (int) env('SCAN_RETENTION_DAYS', 90),
        'raw_output_days' => (int) env('SCAN_RAW_OUTPUT_RETENTION_DAYS', 7),
    ],

    /*
    |--------------------------------------------------------------------------
    | Alerts
    |--------------------------------------------------------------------------
    |
    | Sent when a scan finds NEW critical issues, when a server becomes
    | unreachable, or when its SSH host key changes. Leave a channel empty to
    | disable it.
    |
    */

    'alerts' => [
        'mail_to' => array_filter(array_map('trim', explode(',', (string) env('ALERT_MAIL_TO', '')))),
        'telegram' => [
            'bot_token' => env('ALERT_TELEGRAM_BOT_TOKEN'),
            'chat_id' => env('ALERT_TELEGRAM_CHAT_ID'),
        ],
    ],

];
