<?php

namespace App\Services\ConfigAudit\Checks\Apache;

use App\Services\ConfigAudit\ConfigCheck;
use App\Services\ConfigAudit\Finding;
use App\Services\ConfigAudit\Reference;
use App\Services\ConfigAudit\ScanFacts;

class VersionDisclosure extends ConfigCheck
{
    public function reference(): array
    {
        return Reference::link('Apache docs: ServerTokens', 'https://httpd.apache.org/docs/2.4/mod/core.html#servertokens');
    }

    public function name(): string
    {
        return 'Apache Version Disclosure';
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

        $tokens = (string) ($facts->apache['server_tokens'] ?? 'full');
        $signature = (string) ($facts->apache['server_signature'] ?? 'off');
        $tokensHidden = in_array($tokens, ['prod', 'productonly'], true);
        $signatureHidden = $signature === 'off';

        if ($tokensHidden && $signatureHidden) {
            return $this->passed('ServerTokens Prod and ServerSignature Off: version details are hidden.');
        }

        return $this->failed('warning', 5, "ServerTokens {$tokens}, ServerSignature {$signature}: Apache/OS versions are published.", $this->recommendation(
            'apache',
            'warning',
            'Hide Apache and OS Versions (ServerTokens / ServerSignature)',
            'Apache sends its version, OS and modules in the Server header and on error pages, giving scanners an exact list of CVEs to try.',
            "ServerTokens {$tokens}; ServerSignature {$signature}",
            'ServerTokens Prod; ServerSignature Off',
            'Removes free reconnaissance information for automated vulnerability scanners.',
            $facts->apacheDropInCommand(['ServerTokens' => 'Prod', 'ServerSignature' => 'Off']),
        ));
    }
}
