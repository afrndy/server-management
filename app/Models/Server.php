<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Database\Eloquent\Relations\HasOne;

class Server extends Model
{
    use HasFactory;

    /**
     * How long a queued scan may wait before the UI warns that no queue worker is running.
     */
    public const QUEUE_WORKER_GRACE_SECONDS = 60;

    /**
     * A queued/running state older than this is stale (e.g. the worker was killed).
     */
    public const SCAN_STALE_AFTER_MINUTES = 30;

    /**
     * Stages a running scan reports, in order, with the label shown in the progress dialog.
     */
    public const SCAN_STEPS = [
        'connecting' => 'Connecting via SSH & checking root access',
        'system' => 'Reading OS, CPU, memory & disk',
        'services' => 'Inspecting Nginx, Apache & PHP-FPM',
        'security' => 'Checking SSH, firewall & security updates',
        'config' => 'Auditing full web server configuration & TLS certificates',
        'logs' => 'Reading & analyzing server logs',
        'recommendations' => 'Scoring & generating recommendations',
    ];

    protected $fillable = [
        'name',
        'ip_address',
        'ssh_port',
        'ssh_username',
        'auth_type',
        'ssh_password',
        'ssh_private_key',
        'ssh_key_passphrase',
        'privilege_mode',
        'sudo_use_ssh_password',
        'privilege_password',
        'ssh_host_key_algorithm',
        'ssh_host_key_fingerprint',
        'ssh_host_key_trusted_at',
        'status',
        'scan_state',
        'scan_state_changed_at',
        'scan_step',
        'scan_trigger',
        'scan_requested_by',
        'scan_cancel_requested_at',
        'last_scanned_at',
        'last_error',
        'os_info',
        'cpu_cores',
        'ram_total_mb',
        'ram_used_mb',
        'disk_total_gb',
        'disk_used_gb',
        'load_average',
        'uptime',
        'web_server_type',
        'performance_score',
        'security_score',
    ];

    /**
     * The encrypted cast decrypts these on read, so they must never be serialized.
     *
     * @var list<string>
     */
    protected $hidden = [
        'ssh_password',
        'ssh_private_key',
        'ssh_key_passphrase',
        'privilege_password',
    ];

    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return [
            'ssh_password' => 'encrypted',
            'ssh_private_key' => 'encrypted',
            'ssh_key_passphrase' => 'encrypted',
            'privilege_password' => 'encrypted',
            'sudo_use_ssh_password' => 'boolean',
            'ssh_host_key_trusted_at' => 'datetime',
            'scan_state_changed_at' => 'datetime',
            'scan_cancel_requested_at' => 'datetime',
            'last_scanned_at' => 'datetime',
            'performance_score' => 'integer',
            'security_score' => 'integer',
            'cpu_cores' => 'integer',
            'ram_total_mb' => 'integer',
            'ram_used_mb' => 'integer',
            'disk_total_gb' => 'float',
            'disk_used_gb' => 'float',
        ];
    }

    public function scans(): HasMany
    {
        return $this->hasMany(ServerScan::class)->latest('scanned_at');
    }

    public function latestScan(): HasOne
    {
        return $this->hasOne(ServerScan::class)->latestOfMany('scanned_at');
    }

    public function recommendations(): HasMany
    {
        return $this->hasMany(ServerRecommendation::class);
    }

    public function recommendationEvents(): HasMany
    {
        return $this->hasMany(RecommendationEvent::class)->latest()->latest('id');
    }

    public function logs(): HasMany
    {
        return $this->hasMany(ServerLog::class)->latest();
    }

    /**
     * Password to hand to sudo/su when elevating scan commands.
     *
     * For sudo, the SSH login password is reused when requested (and only
     * when the login itself uses a password).
     */
    public function elevationPassword(): ?string
    {
        if ($this->privilege_mode === 'sudo' && $this->sudo_use_ssh_password && $this->auth_type === 'password') {
            return $this->ssh_password;
        }

        return $this->privilege_password ?: null;
    }

    /**
     * A scan is queued or running. States older than the job timeout are treated
     * as stale (e.g. the worker was killed), so the server never stays stuck.
     */
    public function isScanInProgress(): bool
    {
        return in_array($this->scan_state, ['queued', 'running'], true)
            && $this->scan_state_changed_at
            && $this->scan_state_changed_at->gt(now()->subMinutes(self::SCAN_STALE_AFTER_MINUTES));
    }

    /**
     * Servers with a scan queued or running (stale states excluded, see isScanInProgress()).
     *
     * @param  array<int, string>  $states
     */
    public function scopeScanInProgress(Builder $query, array $states = ['queued', 'running']): void
    {
        $query->whereIn('scan_state', $states)
            ->where('scan_state_changed_at', '>', now()->subMinutes(self::SCAN_STALE_AFTER_MINUTES));
    }

    /**
     * A queued scan normally starts within seconds; waiting longer means no queue worker is running.
     */
    public function isWaitingForQueueWorker(): bool
    {
        return $this->scan_state === 'queued'
            && $this->scan_state_changed_at
            && $this->scan_state_changed_at->lt(now()->subSeconds(self::QUEUE_WORKER_GRACE_SECONDS));
    }

    /**
     * @param  array{scan_trigger?: string|null, scan_requested_by?: string|null}  $context  who/what started the scan
     */
    public function markScanState(?string $state, array $context = []): void
    {
        $attributes = ['scan_state' => $state, 'scan_state_changed_at' => $state ? now() : null, 'scan_step' => null];

        // Finished: forget who started it and any pending cancel. Queued/running: keep them.
        if ($state === null) {
            $attributes += ['scan_trigger' => null, 'scan_requested_by' => null, 'scan_cancel_requested_at' => null];
        }

        $this->forceFill(array_merge($attributes, array_filter($context, fn ($value): bool => $value !== null)))->saveQuietly();
    }

    /**
     * Record which stage a running scan has reached (shown live in the progress dialog).
     */
    public function markScanStep(string $step): void
    {
        $this->forceFill(['scan_step' => $step])->saveQuietly();
    }

    /**
     * Read from the database: the cancel request is made by another process (the web request).
     */
    public function isScanCancelRequested(): bool
    {
        return static::query()->whereKey($this->getKey())->whereNotNull('scan_cancel_requested_at')->exists();
    }

    public function getRamUsagePercentageAttribute(): int
    {
        if (! $this->ram_total_mb || $this->ram_total_mb <= 0) {
            return 0;
        }

        return (int) round(($this->ram_used_mb / $this->ram_total_mb) * 100);
    }

    public function getDiskUsagePercentageAttribute(): int
    {
        if (! $this->disk_total_gb || $this->disk_total_gb <= 0) {
            return 0;
        }

        return (int) round(($this->disk_used_gb / $this->disk_total_gb) * 100);
    }

    public function getOverallScoreAttribute(): int
    {
        if (! $this->last_scanned_at) {
            return 0;
        }

        return (int) round((($this->performance_score ?? 0) + ($this->security_score ?? 0)) / 2);
    }

    public function getGradeAttribute(): array
    {
        if (! $this->last_scanned_at) {
            return [
                'grade' => 'N/A',
                'label' => 'Not Scanned',
                'badge' => 'badge-soft-secondary',
                'text_color' => 'text-secondary',
                'bg_color' => '#f3f6f9',
            ];
        }

        $score = $this->overall_score;

        if ($score >= 90) {
            return [
                'grade' => 'A+',
                'label' => 'Exceptional',
                'badge' => 'badge-soft-success',
                'text_color' => 'text-success',
                'bg_color' => 'rgba(10, 179, 156, 0.1)',
            ];
        } elseif ($score >= 80) {
            return [
                'grade' => 'A',
                'label' => 'Optimal',
                'badge' => 'badge-soft-success',
                'text_color' => 'text-success',
                'bg_color' => 'rgba(10, 179, 156, 0.1)',
            ];
        } elseif ($score >= 70) {
            return [
                'grade' => 'B',
                'label' => 'Good',
                'badge' => 'badge-soft-info',
                'text_color' => 'text-info',
                'bg_color' => 'rgba(41, 156, 219, 0.1)',
            ];
        } elseif ($score >= 55) {
            return [
                'grade' => 'C',
                'label' => 'Fair (Needs Tuning)',
                'badge' => 'badge-soft-warning',
                'text_color' => 'text-warning',
                'bg_color' => 'rgba(247, 184, 75, 0.15)',
            ];
        } else {
            return [
                'grade' => 'D',
                'label' => 'Critical (At Risk)',
                'badge' => 'badge-soft-danger',
                'text_color' => 'text-danger',
                'bg_color' => 'rgba(240, 101, 72, 0.12)',
            ];
        }
    }
}
