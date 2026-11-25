<?php

namespace App\Services\ConfigAudit\Checks\Apache;

use App\Services\ConfigAudit\ConfigCheck;
use App\Services\ConfigAudit\Finding;
use App\Services\ConfigAudit\Reference;
use App\Services\ConfigAudit\ScanFacts;

class TraceMethod extends ConfigCheck
{
    public function reference(): array
    {
        return Reference::link('Apache docs: TraceEnable', 'https://httpd.apache.org/docs/2.4/mod/core.html#traceenable');
    }

    public function name(): string
    {
        return 'Apache TRACE Method';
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

        $trace = (string) ($facts->apache['trace_enable'] ?? 'on');
        if ($trace === 'off') {
            return $this->passed('TraceEnable Off.');
        }

        return $this->failed('warning', 5, "TraceEnable {$trace}: the HTTP TRACE method is answered.", $this->recommendation(
            'apache',
            'warning',
            'Disable the HTTP TRACE Method (TraceEnable Off)',
            'TRACE echoes the full request back, including cookies and auth headers, which enables Cross-Site Tracing attacks. No application needs it.',
            "TraceEnable {$trace}",
            'TraceEnable Off',
            'Closes the Cross-Site Tracing vector and a common compliance-scan finding.',
            $facts->apacheDropInCommand(['TraceEnable' => 'Off']),
        ));
    }
}
