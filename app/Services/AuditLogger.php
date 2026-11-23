<?php

namespace App\Services;

use App\Models\AuditLog;
use App\Models\Server;
use App\Models\User;

/**
 * Writes the audit trail. Never pass secrets (passwords, keys) in $metadata.
 */
class AuditLogger
{
    /**
     * @param  array<string, mixed>  $metadata
     * @param  User|null  $actor  defaults to the signed-in user (null for system jobs)
     */
    public function log(string $action, string $description, ?Server $server = null, array $metadata = [], ?User $actor = null): AuditLog
    {
        // Resolve the current request at call time (the logger may outlive a request, e.g. in queued jobs).
        $request = app()->runningInConsole() && ! app()->runningUnitTests() ? null : request();
        $actor ??= $request?->user();

        return AuditLog::create([
            'user_id' => $actor?->id,
            'user_name' => $actor?->name,
            'action' => $action,
            'server_id' => $server?->id,
            'server_name' => $server?->name,
            'description' => $description,
            'metadata' => $metadata ?: null,
            'ip_address' => $request?->ip(),
        ]);
    }
}
