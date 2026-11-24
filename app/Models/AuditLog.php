<?php

namespace App\Models;

use Database\Factories\AuditLogFactory;
use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

/**
 * Append-only record of who did what. Rows are never updated.
 */
class AuditLog extends Model
{
    /** @use HasFactory<AuditLogFactory> */
    use HasFactory;

    public const UPDATED_AT = null;

    /**
     * Actions written when a scan job ends, mapped to the outcome shown in the UI.
     */
    public const SCAN_OUTCOMES = [
        'server.scan_completed' => 'completed',
        'server.scan_failed' => 'failed',
        'server.scan_cancelled' => 'cancelled',
        'security.host_key_mismatch' => 'failed',
    ];

    protected $fillable = [
        'user_id',
        'user_name',
        'action',
        'server_id',
        'server_name',
        'description',
        'metadata',
        'ip_address',
    ];

    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return [
            'metadata' => 'array',
            'created_at' => 'datetime',
        ];
    }

    public function user(): BelongsTo
    {
        return $this->belongsTo(User::class);
    }

    public function server(): BelongsTo
    {
        return $this->belongsTo(Server::class);
    }
}
