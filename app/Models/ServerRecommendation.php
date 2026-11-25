<?php

namespace App\Models;

use Database\Factories\ServerRecommendationFactory;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

class ServerRecommendation extends Model
{
    /** @use HasFactory<ServerRecommendationFactory> */
    use HasFactory;

    /**
     * Not handled yet.
     */
    public const Open = 'open';

    /**
     * Someone changed the server. A scan that still detects the issue reopens it.
     */
    public const Fixed = 'fixed';

    /**
     * Deliberately left as it is (accepted risk), with a reason. Scans keep it accepted until the review date.
     */
    public const Accepted = 'accepted';

    public const Statuses = [self::Open, self::Fixed, self::Accepted];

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
        'reference_title',
        'reference_url',
        'status',
        'exception_reason',
        'review_at',
    ];

    /**
     * @var array<string, mixed>
     */
    protected $attributes = [
        'status' => self::Open,
    ];

    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return [
            'review_at' => 'date',
        ];
    }

    public function server(): BelongsTo
    {
        return $this->belongsTo(Server::class);
    }

    public function isOpen(): bool
    {
        return $this->status === self::Open;
    }

    public function isAccepted(): bool
    {
        return $this->status === self::Accepted;
    }

    /**
     * An accepted exception whose review date has come: it should be looked at again.
     */
    public function isExceptionDue(): bool
    {
        return $this->isAccepted() && $this->review_at !== null && ! $this->review_at->isFuture();
    }

    /**
     * Findings nobody has handled yet.
     */
    public function scopeOpen(Builder $query): void
    {
        $query->where('status', self::Open);
    }
}
