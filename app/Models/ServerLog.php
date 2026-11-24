<?php

namespace App\Models;

use Database\Factories\ServerLogFactory;
use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

class ServerLog extends Model
{
    /** @use HasFactory<ServerLogFactory> */
    use HasFactory;

    protected $fillable = [
        'server_id',
        'log_type',
        'file_path',
        'summary',
        'raw_tail',
        'parsed_issues',
    ];

    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return [
            'summary' => 'array',
            'parsed_issues' => 'array',
        ];
    }

    public function server(): BelongsTo
    {
        return $this->belongsTo(Server::class);
    }
}
