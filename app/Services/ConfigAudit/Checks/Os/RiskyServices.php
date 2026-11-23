<?php

namespace App\Services\ConfigAudit\Checks\Os;

use App\Services\ConfigAudit\Finding;
use App\Services\ConfigAudit\Parsers\HardeningParser;
use App\Services\ConfigAudit\ScanFacts;

/**
 * Services the CIS Benchmark says to remove on a server: clear-text remote access and unused network daemons.
 */
class RiskyServices extends HardeningCheck
{
    public function name(): string
    {
        return 'CIS Unnecessary Network Services';
    }

    public function evaluate(ScanFacts $facts): ?Finding
    {
        $running = $this->fact($facts, 'risky_services');
        if (! is_array($running)) {
            return null;
        }
        if ($running === []) {
            return $this->passed('No telnet, rsh, FTP, TFTP or other unnecessary network service is running.');
        }

        $cleartext = array_values(array_filter($running, fn (string $service): bool => HardeningParser::RISKY_SERVICES[$service] ?? false));
        $names = self::summarize($running);
        $status = $cleartext === [] ? 'warning' : 'critical';

        return $this->failed($status, $cleartext === [] ? 5 : 15, "Unnecessary services are running: {$names}.", $this->hardeningRecommendation(
            $status,
            'Stop Unnecessary Network Services',
            "These services run on the server: {$names}. "
                .($cleartext === [] ? 'They are rarely needed on a server and add attack surface.' : 'Telnet, rsh, FTP and TFTP send passwords and data without encryption, so anyone on the network path can read them.'),
            implode(', ', $running).' active',
            'Services stopped and disabled (use SSH/SFTP instead)',
            'Removes clear-text logins and shrinks the attack surface.',
            implode(' && ', array_map(fn (string $service): string => "systemctl disable --now {$service}", $running)),
        ));
    }
}
