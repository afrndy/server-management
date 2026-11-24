<?php

namespace App\Models;

use Database\Factories\ServerRecommendationFactory;
use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

class ServerRecommendation extends Model
{
    /** @use HasFactory<ServerRecommendationFactory> */
    use HasFactory;

    protected $fillable = [
        'server_id',
        'category',
        'rule_key',
        'severity',
        'title',
        'description',
        'current_value',
        'recommended_value',
        'impact',
        'fix_command',
        'is_resolved',
    ];

    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return [
            'is_resolved' => 'boolean',
        ];
    }

    public function server(): BelongsTo
    {
        return $this->belongsTo(Server::class);
    }
}
