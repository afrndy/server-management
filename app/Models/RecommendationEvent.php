<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

/**
 * One step in the history of a recommendation: marked resolved, reopened,
 * or no longer detected by a scan (the finding row itself is deleted then).
 */
class RecommendationEvent extends Model
{
    use HasFactory;

    public const Resolved = 'resolved';

    public const Reopened = 'reopened';

    public const NoLongerDetected = 'no_longer_detected';

    protected $fillable = [
        'server_id',
        'user_id',
        'user_name',
        'event',
        'rule_key',
        'category',
        'severity',
        'title',
    ];

    /**
     * Record an event for a recommendation, keeping a copy of its title so the history outlives the finding.
     */
    public static function record(ServerRecommendation $recommendation, string $event, ?User $user = null): self
    {
        return self::create([
            'server_id' => $recommendation->server_id,
            'user_id' => $user?->id,
            'user_name' => $user?->name,
            'event' => $event,
            'rule_key' => $recommendation->rule_key,
            'category' => $recommendation->category,
            'severity' => $recommendation->severity,
            'title' => $recommendation->title,
        ]);
    }

    public function server(): BelongsTo
    {
        return $this->belongsTo(Server::class);
    }

    public function user(): BelongsTo
    {
        return $this->belongsTo(User::class);
    }
}
