<?php

namespace App\Services\ConfigAudit\Checks\Php;

use App\Services\ConfigAudit\ConfigCheck;
use App\Services\ConfigAudit\Finding;
use App\Services\ConfigAudit\Reference;
use App\Services\ConfigAudit\ScanFacts;

class MemoryLimit extends ConfigCheck
{
    public function reference(): array
    {
        return Reference::link('PHP manual: memory_limit', 'https://www.php.net/manual/en/ini.core.php#ini.memory-limit');
    }

    public function name(): string
    {
        return 'PHP Memory Limit';
    }

    public function pillar(): string
    {
        return 'performance';
    }

    public function evaluate(ScanFacts $facts): ?Finding
    {
        if (empty($facts->php['installed']) || ! isset($facts->php['memory_limit'])) {
            return null;
        }

        $memoryLimit = strtoupper((string) $facts->php['memory_limit']);
        if (! in_array($memoryLimit, ['64M', '128M'], true)) {
            return $this->passed("memory_limit = {$memoryLimit}.");
        }

        return $this->failed('warning', 5, "Constrained memory limit ({$memoryLimit}).", $this->recommendation(
            'php',
            'warning',
            'Increase PHP memory_limit to 256M or 512M',
            "Current PHP memory_limit is {$memoryLimit}. For modern frameworks like Laravel, this limit frequently causes 'Allowed memory size exhausted' errors.",
            "memory_limit = {$memoryLimit}",
            'memory_limit = 256M',
            'Prevents crashes during batch processing, image uploads, and heavy queries.',
            $facts->phpIniSetCommand('memory_limit', '256M'),
        ));
    }
}
