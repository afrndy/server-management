<?php

namespace App\Services\ConfigAudit;

/**
 * One self-contained configuration rule: it decides whether it applies,
 * scores the server and, when something should change, says what and how.
 */
abstract class ConfigCheck
{
    /**
     * Name shown on the scoring page.
     */
    abstract public function name(): string;

    /**
     * @return 'performance'|'security'
     */
    abstract public function pillar(): string;

    /**
     * Evaluate the rule. Null means it does not apply to this server or scan.
     */
    abstract public function evaluate(ScanFacts $facts): ?Finding;

    /**
     * The guideline this rule follows, stored with every recommendation it makes.
     *
     * @return array{title: string, url: string|null}
     */
    abstract public function reference(): array;

    protected function passed(string $detail): Finding
    {
        return new Finding($this->name(), $this->pillar(), 'passed', 0, $detail);
    }

    /**
     * @param  'warning'|'critical'  $status
     * @param  array{category: string, severity: string, title: string, description: string, current_value: string, recommended_value: string, impact: string, fix_command: string, reference_title: string, reference_url: string|null}  $recommendation
     */
    protected function failed(string $status, int $deduction, string $detail, array $recommendation): Finding
    {
        return new Finding($this->name(), $this->pillar(), $status, $deduction, $detail, $recommendation);
    }

    /**
     * Worth improving, but not wrong enough to cost points.
     *
     * @param  array{category: string, severity: string, title: string, description: string, current_value: string, recommended_value: string, impact: string, fix_command: string, reference_title: string, reference_url: string|null}  $recommendation
     */
    protected function advisory(string $detail, array $recommendation): Finding
    {
        return new Finding($this->name(), $this->pillar(), 'info', 0, $detail, $recommendation);
    }

    protected function unverified(string $detail = 'Could not be verified: requires root access (configure sudo/su in the server settings).'): Finding
    {
        return new Finding($this->name(), $this->pillar(), 'unknown', 0, $detail);
    }

    /**
     * "a, b, c and 2 more" for long lists in details and titles.
     *
     * @param  array<int, string>  $items
     */
    protected static function summarize(array $items, int $limit = 4): string
    {
        $items = array_values(array_unique($items));
        $shown = array_slice($items, 0, $limit);
        $rest = count($items) - count($shown);

        return implode(', ', $shown).($rest > 0 ? " and {$rest} more" : '');
    }

    /**
     * @return array{category: string, severity: string, title: string, description: string, current_value: string, recommended_value: string, impact: string, fix_command: string, reference_title: string, reference_url: string|null}
     */
    protected function recommendation(
        string $category,
        string $severity,
        string $title,
        string $description,
        string $currentValue,
        string $recommendedValue,
        string $impact,
        string $fixCommand,
    ): array {
        return [
            'category' => $category,
            'severity' => $severity,
            'title' => $title,
            'description' => $description,
            'current_value' => $currentValue,
            'recommended_value' => $recommendedValue,
            'impact' => $impact,
            'fix_command' => $fixCommand,
            ...Reference::columns($this->reference()),
        ];
    }
}
