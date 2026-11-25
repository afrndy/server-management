<?php

namespace App\Services\ConfigAudit\Checks\Nginx;

use App\Services\ConfigAudit\ConfigCheck;
use App\Services\ConfigAudit\Finding;
use App\Services\ConfigAudit\Reference;
use App\Services\ConfigAudit\ScanFacts;

class WorkerProcesses extends ConfigCheck
{
    public function reference(): array
    {
        return Reference::link('Nginx docs: worker_processes', 'https://nginx.org/en/docs/ngx_core_module.html#worker_processes');
    }

    public function name(): string
    {
        return 'Nginx Worker Processes';
    }

    public function pillar(): string
    {
        return 'performance';
    }

    public function evaluate(ScanFacts $facts): ?Finding
    {
        $workers = (string) ($facts->nginx['worker_processes'] ?? '');

        if (empty($facts->nginx['installed']) || $workers === '' || $workers === 'unknown') {
            return null;
        }
        if ($workers === 'auto') {
            return $this->passed('worker_processes is "auto": one worker per CPU core.');
        }

        $singleWorkerOnMultiCore = $workers === '1' && $facts->cpuCores() > 1;
        $recommendation = $this->recommendation(
            'nginx',
            $singleWorkerOnMultiCore ? 'warning' : 'info',
            'Set worker_processes to "auto"',
            "worker_processes is fixed at {$workers} on a server with {$facts->cpuCores()} CPU core(s). A static value does not follow the available cores.",
            "worker_processes {$workers};",
            'worker_processes auto;',
            'Nginx automatically scales workers across all available CPU cores for maximum multi-core throughput.',
            "sed -i -E 's/^([[:space:]]*)worker_processes[[:space:]]+[^;]+;/\\1worker_processes auto;/' /etc/nginx/nginx.conf && ".$facts->reloadCommand('nginx'),
        );

        return $singleWorkerOnMultiCore
            ? $this->failed('warning', 10, 'Running only 1 worker process on a multi-core CPU.', $recommendation)
            : $this->advisory("worker_processes is fixed at {$workers}; \"auto\" follows the CPU count.", $recommendation);
    }
}
