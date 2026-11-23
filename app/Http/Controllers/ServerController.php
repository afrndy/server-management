<?php

namespace App\Http\Controllers;

use App\Jobs\ScanServer;
use App\Models\AuditLog;
use App\Models\Server;
use App\Services\AuditLogger;
use App\Services\ScanCanceller;
use App\Services\SshService;
use Exception;
use Illuminate\Http\Request;
use Illuminate\Validation\ValidationException;

class ServerController extends Controller
{
    /**
     * Fields whose values must never be written to the audit log.
     */
    protected const SECRET_FIELDS = ['ssh_password', 'ssh_private_key', 'ssh_key_passphrase', 'privilege_password'];

    public function __construct(
        protected SshService $sshService,
        protected AuditLogger $audit
    ) {}

    public function index(Request $request)
    {
        $query = Server::query();

        if ($request->filled('search')) {
            $s = $request->search;
            $query->where(function ($q) use ($s) {
                $q->where('name', 'like', "%{$s}%")
                    ->orWhere('ip_address', 'like', "%{$s}%")
                    ->orWhere('os_info', 'like', "%{$s}%");
            });
        }

        if ($request->filled('status')) {
            $query->where('status', $request->status);
        }

        $servers = $query->withCount(['recommendations as unresolved_issues' => function ($q) {
            $q->where('is_resolved', false);
        }])->latest()->paginate(10);

        return view('servers.index', compact('servers'));
    }

    public function create()
    {
        return view('servers.create');
    }

    public function store(Request $request)
    {
        $validated = $request->validate([
            'name' => ['required', 'string', 'max:255', 'not_regex:/[\x00-\x1F\x7F]/'],
            'ip_address' => ['required', 'string', 'max:255', 'regex:/^[A-Za-z0-9.\-:\[\]]+$/'],
            'ssh_port' => 'required|integer|min:1|max:65535',
            'ssh_username' => 'required|string|max:100',
            'auth_type' => 'required|in:password,key',
            'ssh_password' => 'nullable|required_if:auth_type,password|string',
            'ssh_private_key' => 'nullable|required_if:auth_type,key|string',
            'ssh_key_passphrase' => 'nullable|string',
            ...$this->privilegeRules(),
            'privilege_password' => 'nullable|required_if:privilege_mode,su|string',
        ], $this->privilegeMessages());

        $server = Server::create($this->normalizePrivilegeFields($validated, $request));
        $this->audit->log('server.created', "Added server {$server->ssh_username}@{$server->ip_address}:{$server->ssh_port}", $server, [
            'auth_type' => $server->auth_type,
            'privilege_mode' => $server->privilege_mode,
        ]);

        if ($request->boolean('auto_scan')) {
            $this->queueScan($server, 'initial');

            return redirect()->route('servers.show', $server)
                ->with('success', 'Server added. The initial audit scan is running in the background.');
        }

        return redirect()->route('servers.show', $server)
            ->with('success', 'Server added successfully. Click "Scan Server Now" to run configuration and log analysis.');
    }

    public function show(Server $server)
    {
        $server->load(['latestScan', 'recommendations' => function ($q) {
            $q->orderByRaw("CASE WHEN severity = 'critical' THEN 1 WHEN severity = 'warning' THEN 2 ELSE 3 END");
        }, 'logs', 'recommendationEvents' => fn ($q) => $q->limit(200)]);

        // Logs are ordered newest first; keep the newest entry per log type.
        $logsGrouped = $server->logs->unique('log_type')->keyBy('log_type');

        return view('servers.show', compact('server', 'logsGrouped'));
    }

    public function edit(Server $server)
    {
        return view('servers.edit', compact('server'));
    }

    public function update(Request $request, Server $server)
    {
        $validated = $request->validate([
            'name' => ['required', 'string', 'max:255', 'not_regex:/[\x00-\x1F\x7F]/'],
            'ip_address' => ['required', 'string', 'max:255', 'regex:/^[A-Za-z0-9.\-:\[\]]+$/'],
            'ssh_port' => 'required|integer|min:1|max:65535',
            'ssh_username' => 'required|string|max:100',
            'auth_type' => 'required|in:password,key',
            'ssh_password' => 'nullable|string',
            'ssh_private_key' => 'nullable|string',
            'ssh_key_passphrase' => 'nullable|string',
            ...$this->privilegeRules(),
            'privilege_password' => 'nullable|string',
        ], $this->privilegeMessages());

        // Stored secrets must never be sent to a new host/account without being re-entered;
        // otherwise anyone who can edit a server could redirect it and capture the saved password.
        $targetChanged = $validated['ip_address'] !== $server->ip_address
            || (int) $validated['ssh_port'] !== (int) $server->ssh_port
            || $validated['ssh_username'] !== $server->ssh_username;

        if ($targetChanged) {
            $missingSecret = $validated['auth_type'] === 'key'
                ? (empty($validated['ssh_private_key']) ? 'ssh_private_key' : null)
                : (empty($validated['ssh_password']) ? 'ssh_password' : null);

            if ($missingSecret) {
                throw ValidationException::withMessages([
                    $missingSecret => 'Host, port or username changed: please re-enter the SSH credentials.',
                ]);
            }
        }

        // Switching to su needs a root password unless one is already stored for su (on the same target)
        $hasStoredRootPassword = ! $targetChanged && $server->privilege_mode === 'su' && ! empty($server->privilege_password);
        if ($validated['privilege_mode'] === 'su' && empty($validated['privilege_password']) && ! $hasStoredRootPassword) {
            throw ValidationException::withMessages([
                'privilege_password' => 'The root password is required for the su method.',
            ]);
        }

        $validated = $this->normalizePrivilegeFields($validated, $request, $targetChanged ? null : $server);

        if ($targetChanged) {
            // A different host has a different key: trust it afresh on the next connection.
            $validated += [
                'ssh_host_key_algorithm' => null,
                'ssh_host_key_fingerprint' => null,
                'ssh_host_key_trusted_at' => null,
            ];
        }

        // A newly supplied private key always replaces the passphrase (possibly with none)
        $replacesPrivateKey = ! empty($validated['ssh_private_key']);
        if ($replacesPrivateKey) {
            $validated['ssh_key_passphrase'] = $validated['ssh_key_passphrase'] ?? null;
        }

        // Otherwise don't overwrite stored secrets when their fields are left blank during edit
        foreach (['ssh_password', 'ssh_private_key', 'ssh_key_passphrase'] as $secretField) {
            if ($secretField === 'ssh_key_passphrase' && $replacesPrivateKey) {
                continue;
            }
            if (empty($validated[$secretField])) {
                unset($validated[$secretField]);
            }
        }

        $server->fill($validated);
        $changed = array_keys($server->getDirty());
        $server->save();

        $this->audit->log('server.updated', 'Updated server settings', $server, [
            // Field names only; secret values are never logged.
            'changed_fields' => array_values(array_diff($changed, self::SECRET_FIELDS)),
            'changed_secrets' => array_values(array_intersect($changed, self::SECRET_FIELDS)),
            'target_changed' => $targetChanged,
        ]);

        return redirect()->route('servers.show', $server)
            ->with('success', 'Server details updated successfully!');
    }

    public function destroy(Server $server)
    {
        $this->audit->log('server.deleted', "Deleted server {$server->ssh_username}@{$server->ip_address}:{$server->ssh_port}", $server);
        $server->delete();

        return redirect()->route('servers.index')
            ->with('success', 'Server removed successfully.');
    }

    /**
     * Test SSH Connection (Ajax or Redirect)
     */
    public function testConnection(Server $server)
    {
        $res = $this->sshService->testConnection($server);
        $this->auditConnectionTest($server, $res);

        if (request()->wantsJson() || request()->ajax()) {
            return response()->json($res);
        }

        if ($res['success']) {
            $server->update(['status' => 'online', 'last_error' => null]);

            return back()->with('success', "SSH Connection Successful! Server: {$res['os']} ({$res['uptime']})");
        } else {
            $server->update(['status' => 'error', 'last_error' => $res['message']]);

            return back()->with('error', "SSH Connection Failed: {$res['message']}");
        }
    }

    /**
     * Test Raw SSH Connection before saving server (Ajax)
     */
    public function testRawConnection(Request $request)
    {
        $validated = $request->validate([
            'ip_address' => 'required|string',
            'ssh_port' => 'required|integer|min:1|max:65535',
            'ssh_username' => 'required|string',
            'auth_type' => 'required|in:password,key',
            'ssh_password' => 'nullable|string',
            'ssh_private_key' => 'nullable|string',
            'ssh_key_passphrase' => 'nullable|string',
            ...$this->privilegeRules(),
            'privilege_password' => 'nullable|string',
            'server_id' => 'nullable|integer|exists:servers,id',
        ], $this->privilegeMessages());

        $validated['sudo_use_ssh_password'] = $request->boolean('sudo_use_ssh_password');

        // On the edit form, blank secret fields mean "keep the stored value", so test with those.
        if (! empty($validated['server_id'])) {
            $validated = $this->fillStoredSecrets($validated, Server::findOrFail($validated['server_id']));
        }

        $res = $this->sshService->testCredentials($validated);

        $existing = ! empty($validated['server_id']) ? Server::find($validated['server_id']) : null;
        $this->auditConnectionTest($existing, $res, "{$validated['ssh_username']}@{$validated['ip_address']}:{$validated['ssh_port']}");

        return response()->json($res);
    }

    /**
     * @param  array{success: bool, message: string}  $result
     */
    protected function auditConnectionTest(?Server $server, array $result, ?string $target = null): void
    {
        $target ??= $server ? "{$server->ssh_username}@{$server->ip_address}:{$server->ssh_port}" : 'unknown';

        if (! $result['success'] && str_contains($result['message'], 'has CHANGED')) {
            $this->audit->log('security.host_key_mismatch', $result['message'], $server, ['target' => $target]);

            return;
        }

        $this->audit->log(
            'server.connection_test',
            ($result['success'] ? 'SSH test succeeded' : 'SSH test failed').": {$target}",
            $server,
            ['success' => $result['success'], 'root_access' => $result['privilege']['method'] ?? null]
        );
    }

    /**
     * Validation rules shared by the add/edit forms and the live SSH test.
     *
     * @return array<string, string>
     */
    protected function privilegeRules(): array
    {
        return [
            'privilege_mode' => 'required|in:auto,sudo,su',
            'sudo_use_ssh_password' => 'nullable|boolean',
        ];
    }

    /**
     * @return array<string, string>
     */
    protected function privilegeMessages(): array
    {
        return [
            'privilege_password.required_if' => 'The root password is required for the su method.',
        ];
    }

    /**
     * Store only the secret the chosen root-access method actually uses.
     *
     * @param  array<string, mixed>  $validated
     * @return array<string, mixed>
     */
    protected function normalizePrivilegeFields(array $validated, Request $request, ?Server $existing = null): array
    {
        $mode = $validated['privilege_mode'];
        $reusesSshPassword = $mode === 'sudo'
            && $request->boolean('sudo_use_ssh_password')
            && $validated['auth_type'] === 'password';

        // Only meaningful for sudo; leave the stored preference alone otherwise.
        if ($mode === 'sudo') {
            $validated['sudo_use_ssh_password'] = $reusesSshPassword;
        } else {
            unset($validated['sudo_use_ssh_password']);
        }

        if ($mode === 'auto' || $reusesSshPassword) {
            $validated['privilege_password'] = null;
        } elseif (empty($validated['privilege_password'])) {
            // Blank on edit keeps the stored password, but only for the same method
            // (a stored sudo password must not silently become the root password).
            if ($existing && $existing->privilege_mode === $mode) {
                unset($validated['privilege_password']);
            } else {
                $validated['privilege_password'] = null;
            }
        }

        return $validated;
    }

    /**
     * @param  array<string, mixed>  $params
     * @return array<string, mixed>
     */
    protected function fillStoredSecrets(array $params, Server $server): array
    {
        // Never send stored secrets to a different host/account: that would let a user
        // point the test at a machine they control and capture the saved password.
        $sameTarget = trim((string) $params['ip_address']) === $server->ip_address
            && (int) $params['ssh_port'] === (int) $server->ssh_port
            && trim((string) $params['ssh_username']) === $server->ssh_username;

        if (! $sameTarget) {
            return $params;
        }

        // Same target: hold the test to the already trusted host key as well.
        $params['ssh_host_key_algorithm'] = $server->ssh_host_key_algorithm;
        $params['ssh_host_key_fingerprint'] = $server->ssh_host_key_fingerprint;

        if (empty($params['ssh_password'])) {
            $params['ssh_password'] = $server->ssh_password;
        }

        if (empty($params['ssh_private_key'])) {
            $params['ssh_private_key'] = $server->ssh_private_key;
            if (empty($params['ssh_key_passphrase'])) {
                $params['ssh_key_passphrase'] = $server->ssh_key_passphrase;
            }
        }

        if (empty($params['privilege_password']) && $server->privilege_mode === $params['privilege_mode']) {
            $params['privilege_password'] = $server->privilege_password;
        }

        return $params;
    }

    /**
     * Forget the trusted SSH host key (after a legitimate reinstall / key rotation).
     * The next connection trusts whatever key the server presents.
     */
    public function resetHostKey(Server $server)
    {
        $this->audit->log('server.host_key_reset', "Cleared trusted host key {$server->ssh_host_key_fingerprint}", $server, [
            'previous_fingerprint' => $server->ssh_host_key_fingerprint,
        ]);

        $server->update([
            'ssh_host_key_algorithm' => null,
            'ssh_host_key_fingerprint' => null,
            'ssh_host_key_trusted_at' => null,
        ]);

        return back()->with('success', 'Trusted SSH host key cleared. The key presented on the next connection will be trusted.');
    }

    /**
     * Queue a background scan.
     */
    public function scan(Request $request, Server $server)
    {
        // What the progress dialog needs to follow (and cancel) this scan.
        $watch = ['url' => route('servers.scan-status', $server), 'name' => $server->name, 'cancel_url' => route('servers.scan.cancel', $server)];

        $alreadyRunning = $server->isScanInProgress();
        if (! $alreadyRunning) {
            $this->queueScan($server, 'manual');
        }

        $message = $alreadyRunning
            ? 'A scan for this server is already in progress.'
            : 'Scan started in the background. This page updates automatically when it finishes.';

        // The scan buttons post with fetch so the dialog stays open without a page reload.
        if ($request->expectsJson()) {
            return response()->json(['queued' => ! $alreadyRunning, 'message' => $message, 'watch' => $watch]);
        }

        // Without JavaScript: the dialog re-opens after the redirect.
        return back()->with($alreadyRunning ? 'warning' : 'success', $message)->with('scan_watch', $watch);
    }

    /**
     * Cancel a queued or running scan (a running scan stops at its next stage).
     */
    public function cancelScan(Request $request, Server $server, ScanCanceller $canceller)
    {
        $result = $canceller->cancel($server);

        $message = match ($result) {
            'cancelled' => 'The scan was cancelled.',
            'requested' => 'Cancelling the scan: it stops at the next stage, usually within seconds. Nothing from this scan is saved.',
            'idle' => 'No scan is queued or running for this server.',
        };

        if ($request->expectsJson()) {
            return response()->json(['result' => $result, 'message' => $message]);
        }

        return back()->with($result === 'idle' ? 'warning' : 'success', $message);
    }

    /**
     * Polled by the server page while a scan runs.
     */
    public function scanStatus(Server $server)
    {
        $lastOutcomeAction = AuditLog::query()
            ->where('server_id', $server->id)
            ->whereIn('action', array_keys(AuditLog::SCAN_OUTCOMES))
            ->latest('id')
            ->value('action');

        return response()->json([
            'cancel_requested' => $server->scan_cancel_requested_at !== null,
            'last_outcome' => AuditLog::SCAN_OUTCOMES[$lastOutcomeAction] ?? null,
            'in_progress' => $server->isScanInProgress(),
            'waiting_for_worker' => $server->isWaitingForQueueWorker(),
            'scan_state' => $server->scan_state,
            'scan_step' => $server->scan_step,
            'status' => $server->status,
            'last_scanned_at' => $server->last_scanned_at?->toIso8601String(),
            'last_error' => $server->last_error,
        ]);
    }

    protected function queueScan(Server $server, string $trigger): void
    {
        $server->markScanState('queued', ['scan_trigger' => $trigger, 'scan_requested_by' => auth()->user()?->name]);
        ScanServer::dispatch($server, auth()->id(), $trigger);
        $this->audit->log('server.scan_requested', "Requested a scan ({$trigger})", $server, ['trigger' => $trigger]);
    }

    /**
     * Execute Terminal Command
     */
    public function executeCommand(Request $request, Server $server)
    {
        $request->validate([
            'command' => 'required|string|max:1000',
        ]);

        // Logged before running, so the trail exists even if the command hangs or kills the session.
        $this->audit->log('terminal.command', $request->command, $server, ['command' => $request->command]);

        try {
            $this->sshService->connect($server);
            $output = $this->sshService->execute($request->command);

            return response()->json([
                'success' => true,
                'output' => $output ?: '(Command executed successfully with no standard output)',
            ]);
        } catch (Exception $e) {
            return response()->json([
                'success' => false,
                'error' => $e->getMessage(),
            ], 500);
        }
    }
}
