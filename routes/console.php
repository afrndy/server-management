<?php

use Illuminate\Foundation\Inspiring;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Schedule;

Artisan::command('inspire', function () {
    $this->comment(Inspiring::quote());
})->purpose('Display an inspiring quote');

if (config('monitoring.scheduled_scans.enabled')) {
    Schedule::command('servers:scan-all')
        ->cron(config('monitoring.scheduled_scans.cron'))
        ->withoutOverlapping();
}

Schedule::command('scans:prune')->dailyAt('03:30');
