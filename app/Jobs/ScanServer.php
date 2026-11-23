<?php

namespace App\Jobs;

use App\Exceptions\HostKeyMismatchException;
use App\Models\Server;
use App\Models\User;
use App\Services\AuditLogger;
use App\Services\ServerScannerService;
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

    public function handle(ServerScannerService $scanner, AuditLogger $audit): void
    {
        $this->server->markScanState('running');
        $actor = $this->requestedByUserId ? User::find($this->requestedByUserId) : null;

        try {
            $scan = $scanner->scan($this->server);

            $audit->log('server.scan_completed', "Scan completed ({$this->trigger})", $this->server, [
                'trigger' => $this->trigger,
                'performance_score' => $scan->performance_score,
                'security_score' => $scan->security_score,
                'root_access' => $scan->privilege_method,
            ], $actor);
        } catch (HostKeyMismatchException $e) {
            $audit->log('security.host_key_mismatch', $e->getMessage(), $this->server, [
                'expected' => $e->expectedFingerprint,
                'actual' => $e->actualFingerprint,
            ], $actor);
        } catch (Throwable $e) {
            $audit->log('server.scan_failed', "Scan failed ({$this->trigger}): {$e->getMessage()}", $this->server, ['trigger' => $this->trigger], $actor);
        } finally {
            $this->server->markScanState(null);
        }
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
