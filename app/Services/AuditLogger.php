<?php

namespace App\Services;

use App\Models\AuditLog;
use App\Models\Server;
use App\Models\User;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\RateLimiter;

/**
 * Writes the audit trail. Never pass secrets (passwords, keys) in $metadata.
 *
 * Security-relevant actions are also sent to the alert channels (AlertNotifier), so that nobody
 * has to be watching the audit log page to notice an attack or a rogue admin.
 */
class AuditLogger
{
    /**
     * Actions that always raise an alert, with the alert title.
     *
     * @var array<string, string>
     */
    public const ALERTED_ACTIONS = [
        'security.host_key_mismatch' => 'SSH host key CHANGED',
        'server.host_key_reset' => 'Trusted SSH host key was reset',
        'auth.2fa_locked' => 'Sign-in locked after repeated wrong 2FA codes',
        'auth.2fa_disabled' => 'Two-factor authentication was disabled',
        'auth.2fa_reset_by_admin' => 'Two-factor authentication was removed by an admin',
    ];

    /**
     * Failed logins for one name within the window before an alert is sent (once per window).
     */
    public const FAILED_LOGIN_ALERT_THRESHOLD = 10;

    public const FAILED_LOGIN_WINDOW_SECONDS = 900;

    public function __construct(
        protected AlertNotifier $alerts
    ) {}

    /**
     * @param  array<string, mixed>  $metadata
     * @param  User|null  $actor  defaults to the signed-in user (null for system jobs)
     */
    public function log(string $action, string $description, ?Server $server = null, array $metadata = [], ?User $actor = null): AuditLog
    {
        // Resolve the current request at call time (the logger may outlive a request, e.g. in queued jobs).
        $request = app()->runningInConsole() && ! app()->runningUnitTests() ? null : request();
        $actor ??= $request?->user();

        $entry = AuditLog::create([
            'user_id' => $actor?->id,
            'user_name' => $actor?->name,
            'action' => $action,
            'server_id' => $server?->id,
            'server_name' => $server?->name,
            'description' => $description,
            'metadata' => $metadata ?: null,
            'ip_address' => $request?->ip(),
        ]);

        $title = $this->alertTitle($entry);
        if ($title !== null) {
            $this->alerts->send($title, array_values(array_filter([
                $description,
                $entry->user_name ? "By: {$entry->user_name}".($entry->ip_address ? " ({$entry->ip_address})" : '') : null,
                $entry->ip_address && ! $entry->user_name ? "From: {$entry->ip_address}" : null,
            ])), $server);
        }

        return $entry;
    }

    protected function alertTitle(AuditLog $entry): ?string
    {
        if (isset(self::ALERTED_ACTIONS[$entry->action])) {
            return self::ALERTED_ACTIONS[$entry->action];
        }

        $metadata = $entry->metadata ?? [];

        if ($entry->action === 'user.created' && ($metadata['role'] ?? null) === 'admin') {
            return 'A new admin account was created';
        }

        if ($entry->action === 'user.updated' && ($metadata['role']['to'] ?? null) === 'admin') {
            return 'An account was promoted to admin';
        }

        if ($entry->action === 'auth.login_failed') {
            return $this->failedLoginBurstTitle((string) ($metadata['username'] ?? ''));
        }

        return null;
    }

    /**
     * Alert once per window when one account name collects many failed logins (password guessing).
     */
    protected function failedLoginBurstTitle(string $username): ?string
    {
        $key = 'audit-failed-logins:'.mb_strtolower($username);
        RateLimiter::hit($key, self::FAILED_LOGIN_WINDOW_SECONDS);

        if (RateLimiter::attempts($key) < self::FAILED_LOGIN_ALERT_THRESHOLD) {
            return null;
        }

        // Cache::add only succeeds for the first caller in the window.
        if (! Cache::add($key.':alerted', true, self::FAILED_LOGIN_WINDOW_SECONDS)) {
            return null;
        }

        return 'Repeated failed sign-ins for "'.mb_substr($username, 0, 100).'"';
    }
}
