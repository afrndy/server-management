<?php

namespace App\Services\ConfigAudit\Checks\Apache;

use App\Services\ConfigAudit\ConfigCheck;
use App\Services\ConfigAudit\Finding;
use App\Services\ConfigAudit\Reference;
use App\Services\ConfigAudit\ScanFacts;

class RequestTimeout extends ConfigCheck
{
    protected const RECOMMENDED_SECONDS = 60;

    public function reference(): array
    {
        return Reference::link('Apache docs: mod_reqtimeout', 'https://httpd.apache.org/docs/2.4/mod/mod_reqtimeout.html');
    }

    public function name(): string
    {
        return 'Apache Request Timeout';
    }

    public function pillar(): string
    {
        return 'security';
    }

    public function evaluate(ScanFacts $facts): ?Finding
    {
        if (! $facts->hasFullConfig('apache')) {
            return null;
        }

        $timeout = (int) ($facts->apache['timeout'] ?? 60);
        if ($timeout <= self::RECOMMENDED_SECONDS) {
            return $this->passed("Timeout {$timeout}s.");
        }

        return $this->failed('warning', 5, "Timeout is {$timeout}s: slow clients can hold workers for minutes.", $this->recommendation(
            'apache',
            'warning',
            'Lower the Apache Timeout (Slowloris Protection)',
            "Apache waits up to {$timeout} seconds for each read/write. Slow-request attacks (Slowloris) exploit long timeouts to tie up every worker with very little traffic.",
            "Timeout {$timeout}",
            'Timeout '.self::RECOMMENDED_SECONDS,
            'Makes the server far harder to exhaust with slow-connection denial-of-service attacks.',
            $facts->apacheDropInCommand(['Timeout' => (string) self::RECOMMENDED_SECONDS]),
        ));
    }
}
