<?php

namespace App\Services\ConfigAudit\Checks\Nginx;

use App\Services\ConfigAudit\ConfigCheck;
use App\Services\ConfigAudit\Finding;
use App\Services\ConfigAudit\Reference;
use App\Services\ConfigAudit\ScanFacts;

class WorkerConnections extends ConfigCheck
{
    public function reference(): array
    {
        return Reference::link('Nginx docs: worker_connections', 'https://nginx.org/en/docs/ngx_core_module.html#worker_connections');
    }

    public function name(): string
    {
        return 'Nginx Worker Connections';
    }

    public function pillar(): string
    {
        return 'performance';
    }

    public function evaluate(ScanFacts $facts): ?Finding
    {
        if (empty($facts->nginx['installed'])) {
            return null;
        }

        $connections = (int) ($facts->nginx['worker_connections'] ?? 1024);
        if ($connections >= 1024) {
            return $this->passed("worker_connections is {$connections}.");
        }

        return $this->failed('warning', 10, 'Worker connections configured below 1024.', $this->recommendation(
            'nginx',
            'warning',
            'Increase Nginx worker_connections',
            "Current worker_connections is set to {$connections}. This restricts the number of simultaneous concurrent connections Nginx can handle.",
            "worker_connections {$connections};",
            'worker_connections 2048;',
            'Prevents "worker_connections are not enough" errors and enables serving thousands of concurrent users.',
            "sed -i -E 's/worker_connections[[:space:]]+[0-9]+/worker_connections 2048/' /etc/nginx/nginx.conf && ".$facts->reloadCommand('nginx'),
        ));
    }
}
