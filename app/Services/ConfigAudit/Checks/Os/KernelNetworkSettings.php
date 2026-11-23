<?php

namespace App\Services\ConfigAudit\Checks\Os;

use App\Services\ConfigAudit\Finding;
use App\Services\ConfigAudit\Parsers\HardeningParser;
use App\Services\ConfigAudit\ScanFacts;

/**
 * Kernel settings that stop spoofed packets, redirects, SYN floods and memory-layout guessing.
 */
class KernelNetworkSettings extends HardeningCheck
{
    public function name(): string
    {
        return 'CIS Kernel Network Hardening';
    }

    public function evaluate(ScanFacts $facts): ?Finding
    {
        $values = $this->fact($facts, 'sysctl');
        if (! is_array($values)) {
            return null;
        }

        $wrong = [];
        foreach (HardeningParser::SYSCTL_EXPECTED as $key => $expected) {
            if (isset($values[$key]) && $values[$key] !== $expected) {
                $wrong[$key] = $values[$key];
            }
        }
        if ($wrong === []) {
            return $this->passed('Kernel network and memory settings match the CIS Benchmark.');
        }

        $current = [];
        $wanted = [];
        $lines = [];
        foreach ($wrong as $key => $value) {
            $current[] = "{$key} = {$value}";
            $wanted[] = "{$key} = ".HardeningParser::SYSCTL_EXPECTED[$key];
            $lines[] = "{$key} = ".HardeningParser::SYSCTL_EXPECTED[$key];
        }
        $deduction = count($wrong) >= 3 ? 10 : 5;

        return $this->failed('warning', $deduction, count($wrong).' kernel setting'.(count($wrong) === 1 ? '' : 's').' differ from the CIS Benchmark: '.self::summarize(array_keys($wrong)).'.', $this->hardeningRecommendation(
            'warning',
            'Apply CIS Kernel Hardening Settings',
            'These kernel settings are not at the value the CIS Benchmark asks for. They control whether the server accepts forged routing packets, resists SYN floods and randomizes memory addresses: '.self::summarize(array_keys($wrong)).'.',
            implode(', ', $current),
            implode(', ', $wanted),
            'Blocks several network spoofing and flood attacks and makes memory exploits harder.',
            "printf '".implode('\\n', $lines)."\\n' > /etc/sysctl.d/99-server-hardening.conf && sysctl --system",
        ));
    }
}
