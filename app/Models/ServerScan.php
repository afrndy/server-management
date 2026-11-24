<?php

namespace App\Models;

use Database\Factories\ServerScanFactory;
use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

class ServerScan extends Model
{
    /** @use HasFactory<ServerScanFactory> */
    use HasFactory;

    protected $fillable = [
        'server_id',
        'scanned_at',
        'system_config',
        'nginx_config',
        'apache_config',
        'php_config',
        'database_config',
        'hardening_config',
        'ssh_config',
        'security_config',
        'raw_output',
        'performance_score',
        'security_score',
        'privilege_method',
        'privilege_error',
        'incomplete_checks',
    ];

    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return [
            'scanned_at' => 'datetime',
            'system_config' => 'array',
            'nginx_config' => 'array',
            'apache_config' => 'array',
            'php_config' => 'array',
            'database_config' => 'array',
            'hardening_config' => 'array',
            'ssh_config' => 'array',
            'security_config' => 'array',
            'raw_output' => 'array',
            'performance_score' => 'integer',
            'security_score' => 'integer',
            'incomplete_checks' => 'array',
        ];
    }

    public function server(): BelongsTo
    {
        return $this->belongsTo(Server::class);
    }
}
