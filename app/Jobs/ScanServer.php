<?php

namespace App\Jobs;

use App\Exceptions\HostKeyMismatchException;
use App\Exceptions\ScanCancelledException;
use App\Models\Server;
use App\Models\ServerRecommendation;
use App\Models\User;
use App\Services\AlertNotifier;
use App\Services\AuditLogger;
use App\Services\ServerScannerService;
use Carbon\Carbon;
use Illuminate\Contracts\Queue\ShouldBeUnique;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Queue\Queueable;
use Throwable;

/**
 * Runs a full SSH scan in the background so the browser never waits on it.
 */
class ScanServer implements ShouldBeUnique, ShouldQueue
{
    use Queueable;

    /**
     * A scan reads dozens of remote commands and logs; give it room.
     */
    public int $timeout = 600;

    /**
     * Scans are not retried automatically: a failure is recorded and shown instead.
     */
    public int $tries = 1;

    /**
     * Never queue the same server twice at once.
     */
    public int $uniqueFor = 900;

    /**
     * @param  'manual'|'scheduled'|'initial'  $trigger
     */
    public function __construct(
        public Server $server,
        public ?int $requestedByUserId = null,
        public string $trigger = 'manual',
    ) {}

    public function uniqueId(): string
    {
        return (string) $this->server->id;
    }

    public function handle(ServerScannerService $scanner, AuditLogger $audit, AlertNotifier $alerts): void
    {
        $actor = $this->requestedByUserId ? User::find($this->requestedByUserId) : null;
        $this->server->markScanState('running', ['scan_trigger' => $this->trigger, 'scan_requested_by' => $actor?->name]);
        $previousStatus = $this->server->status;
        $startedAt = now()->subSecond();
        $timer = microtime(true);

        try {
            $scan = $scanner->scan($this->server);

            $audit->log('server.scan_completed', "Scan completed ({$this->trigger})", $this->server, [
                'trigger' => $this->trigger,
                'performance_score' => $scan->performance_score,
                'security_score' => $scan->security_score,
                'root_access' => $scan->privilege_method,
                'duration_seconds' => (int) round(microtime(true) - $timer),
            ], $actor);

            $this->alertNewCriticalIssues($alerts, $startedAt);
        } catch (ScanCancelledException $e) {
            $audit->log('server.scan_cancelled', "Scan cancelled ({$this->trigger}) before: ".(Server::SCAN_STEPS[$e->stage] ?? $e->stage), $this->server, [
                'trigger' => $this->trigger,
                'stage' => $e->stage,
                'duration_seconds' => (int) round(microtime(true) - $timer),
            ], $actor);
        } catch (HostKeyMismatchException $e) {
            $audit->log('security.host_key_mismatch', $e->getMessage(), $this->server, [
                'expected' => $e->expectedFingerprint,
                'actual' => $e->actualFingerprint,
            ], $actor);

            $alerts->send("SSH host key CHANGED on {$this->server->name}", [
                "Expected {$e->expectedFingerprint}, got {$e->actualFingerprint}.",
                'No credentials were sent. Verify the server before resetting the trusted key.',
            ], $this->server);
        } catch (Throwable $e) {
            $audit->log('server.scan_failed', "Scan failed ({$this->trigger}): {$e->getMessage()}", $this->server, [
                'trigger' => $this->trigger,
                'duration_seconds' => (int) round(microtime(true) - $timer),
            ], $actor);

            // Alert on the transition only, so an unreachable server doesn't alert every day.
            if ($previousStatus !== 'error') {
                $alerts->send("Server unreachable: {$this->server->name}", [
                    "{$this->server->ssh_username}@{$this->server->ip_address}:{$this->server->ssh_port}",
                    $e->getMessage(),
                ], $this->server);
            }
        } finally {
            $this->server->markScanState(null);
        }
    }

    /**
     * Only issues first detected by this scan; known issues are not repeated.
     */
    protected function alertNewCriticalIssues(AlertNotifier $alerts, Carbon $startedAt): void
    {
        $newCritical = ServerRecommendation::where('server_id', $this->server->id)
            ->where('severity', 'critical')
            ->where('is_resolved', false)
            ->where('created_at', '>=', $startedAt)
            ->pluck('title');

        if ($newCritical->isEmpty()) {
            return;
        }

        $alerts->send(
            "{$newCritical->count()} new critical issue(s) on {$this->server->name}",
            $newCritical->all(),
            $this->server
        );
    }

    /**
     * Called when the worker kills the job (e.g. timeout): never leave the server stuck in "running".
     */
    public function failed(?Throwable $exception): void
    {
        $this->server->markScanState(null);
        $this->server->update([
            'status' => 'error',
            'last_error' => 'Scan aborted: '.($exception?->getMessage() ?? 'worker stopped'),
        ]);
    }
}
