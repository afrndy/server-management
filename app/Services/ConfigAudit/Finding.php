<?php

namespace App\Services\ConfigAudit;

/**
 * Outcome of one configuration check: a scoring entry plus, when something
 * should change, the recommendation shown to the operator.
 */
final class Finding
{
    /**
     * @param  'performance'|'security'  $pillar
     * @param  'passed'|'info'|'warning'|'critical'|'unknown'  $status
     * @param  array{category: string, severity: string, title: string, description: string, current_value: string, recommended_value: string, impact: string, fix_command: string, reference_title: string, reference_url: string|null}|null  $recommendation
     */
    public function __construct(
        public readonly string $name,
        public readonly string $pillar,
        public readonly string $status,
        public readonly int $deduction,
        public readonly string $detail,
        public readonly ?array $recommendation = null,
    ) {}

    /**
     * @return array{name: string, status: string, penalty: int, detail: string, category: string}
     */
    public function toScoreEntry(): array
    {
        return [
            'name' => $this->name,
            'status' => $this->status,
            'penalty' => -$this->deduction,
            'detail' => $this->detail,
            'category' => $this->recommendation['category'] ?? $this->pillar,
        ];
    }
}
