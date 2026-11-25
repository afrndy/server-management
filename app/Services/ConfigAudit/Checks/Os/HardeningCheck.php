<?php

namespace App\Services\ConfigAudit\Checks\Os;

use App\Services\ConfigAudit\ConfigCheck;
use App\Services\ConfigAudit\Reference;
use App\Services\ConfigAudit\ScanFacts;

/**
 * Base for the OS hardening rules (CIS Benchmark for Linux servers). All of them are security rules
 * and stay silent for scans that carry no hardening data.
 */
abstract class HardeningCheck extends ConfigCheck
{
    public function pillar(): string
    {
        return 'security';
    }

    /**
     * Check names carry the CIS control topic, e.g. "CIS Time Synchronization".
     */
    public function reference(): array
    {
        return Reference::cis(preg_replace('/^CIS /', '', $this->name()));
    }

    /**
     * Value read by HardeningParser, or null when it is missing (older scan or unreadable).
     */
    protected function fact(ScanFacts $facts, string $key): mixed
    {
        return $facts->hardening[$key] ?? null;
    }

    /**
     * @param  'warning'|'critical'|'info'  $severity
     * @return array{category: string, severity: string, title: string, description: string, current_value: string, recommended_value: string, impact: string, fix_command: string, reference_title: string, reference_url: string|null}
     */
    protected function hardeningRecommendation(
        string $severity,
        string $title,
        string $description,
        string $currentValue,
        string $recommendedValue,
        string $impact,
        string $fixCommand,
    ): array {
        return $this->recommendation('hardening', $severity, $title, $description, $currentValue, $recommendedValue, $impact, $fixCommand);
    }
}
