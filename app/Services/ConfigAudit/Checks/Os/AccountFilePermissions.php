<?php

namespace App\Services\ConfigAudit\Checks\Os;

use App\Services\ConfigAudit\Finding;
use App\Services\ConfigAudit\Parsers\HardeningParser;
use App\Services\ConfigAudit\ScanFacts;

/**
 * Account files, the SSH config and the system crontab must be owned by root and closed to other users.
 */
class AccountFilePermissions extends HardeningCheck
{
    public function name(): string
    {
        return 'CIS Account File Permissions';
    }

    public function evaluate(ScanFacts $facts): ?Finding
    {
        $files = $this->fact($facts, 'files');
        if (! is_array($files) || $files === []) {
            return null;
        }

        $loose = [];
        foreach ($files as $file) {
            $maxMode = HardeningParser::FILE_MAX_MODE[$file['path']] ?? null;
            if ($maxMode === null) {
                continue;
            }
            $tooOpen = (HardeningParser::modeBits($file['mode']) & ~$maxMode & 0777) !== 0;
            if ($tooOpen || $file['owner'] !== 'root') {
                $loose[] = $file;
            }
        }
        if ($loose === []) {
            return $this->passed('Account files, sshd_config and /etc/crontab have safe owners and permissions.');
        }

        $secretFilesOpen = array_filter($loose, fn (array $file): bool => in_array($file['path'], ['/etc/shadow', '/etc/gshadow'], true)
            && (HardeningParser::modeBits($file['mode']) & 0007) !== 0);
        $critical = $secretFilesOpen !== [];
        $status = $critical ? 'critical' : 'warning';

        $describe = fn (array $file): string => "{$file['path']} ({$file['mode']}, {$file['owner']})";
        $summary = self::summarize(array_map($describe, $loose));
        $fixes = array_map(fn (array $file): string => $this->fixFor($file), $loose);

        return $this->failed($status, $critical ? 20 : 5, "Loose permissions on: {$summary}.", $this->hardeningRecommendation(
            $status,
            'Fix Permissions of Account and Config Files',
            "These files are owned by someone other than root or can be read or changed by other users: {$summary}. "
                .($critical ? 'Password hashes are readable by every local user, which allows offline password cracking.' : 'Other local users or hacked websites could read or alter them.'),
            implode(', ', array_map($describe, $loose)),
            'Owner root, mode '.implode(', ', array_map(fn (array $file): string => $file['path'].' '.decoct(HardeningParser::FILE_MAX_MODE[$file['path']]), $loose)).' or stricter',
            'Keeps password hashes and login configuration away from other local users.',
            implode(' && ', $fixes),
        ));
    }

    /**
     * @param  array{path: string, mode: string, owner: string}  $file
     */
    protected function fixFor(array $file): string
    {
        $mode = decoct(HardeningParser::FILE_MAX_MODE[$file['path']]);

        return "chown root {$file['path']} && chmod {$mode} {$file['path']}";
    }
}
