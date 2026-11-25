<?php

namespace App\Services\ConfigAudit\Checks\Database;

use App\Services\ConfigAudit\Finding;
use App\Services\ConfigAudit\Reference;
use App\Services\ConfigAudit\ScanFacts;

/**
 * Reports once per engine when its settings could not be read, so a missing value never looks like a pass.
 * The individual checks stay silent in that case.
 */
class SettingsReadable extends DatabaseCheck
{
    public function reference(): array
    {
        return Reference::internal('the database settings are needed to check it');
    }

    public function name(): string
    {
        return match ($this->engine) {
            'mysql' => 'MySQL/MariaDB Settings',
            'postgresql' => 'PostgreSQL Settings',
            'redis' => 'Redis Settings',
        };
    }

    public function pillar(): string
    {
        return 'security';
    }

    public function evaluate(ScanFacts $facts): ?Finding
    {
        $data = $this->engineData($facts);
        if ($data === null) {
            return null;
        }

        $unreadable = match ($this->engine) {
            'mysql' => $data['variables'] === null || $data['anonymous_users'] === null,
            'postgresql' => $data['settings'] === null || $data['hba_trust'] === null,
            'redis' => $data['config'] === null,
        };

        $reason = $this->engine === 'mysql'
            ? 'requires root access and a MySQL login for root (no password, or credentials in /root/.my.cnf).'
            : 'requires root access (configure sudo/su in the server settings).';

        return $unreadable
            ? $this->unverified($this->label($facts).' is installed but its settings could not be read: '.$reason)
            : null;
    }
}
