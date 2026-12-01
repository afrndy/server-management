<?php

namespace App\Services;

use App\Exceptions\CommandTimedOutException;
use App\Exceptions\HostKeyMismatchException;
use App\Exceptions\SshConnectionException;
use App\Models\Server;
use Carbon\Carbon;
use Exception;
use phpseclib4\Crypt\PublicKeyLoader;
use phpseclib4\Exception\BaseException as SshLibraryException;
use phpseclib4\Net\SSH2;

class SshService
{
    /**
     * Admin binaries (nginx, apache2ctl, ufw, sshd...) live in sbin, which is
     * often missing from a non-root user's non-interactive SSH PATH.
     */
    protected const PATH_PREFIX = 'export PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"; ';

    /**
     * Longest a single remote command may take once logged in. The short connect timeout
     * must not apply here: dnf/apt metadata or large logs are quiet for well over 10 seconds.
     */
    public const COMMAND_TIMEOUT_SECONDS = 120;

    protected ?SSH2 $ssh = null;

    protected ?Server $server = null;

    /**
     * @var array{algorithm: string, fingerprint: string}|null
     */
    protected ?array $hostKey = null;

    protected int $timeout = 10;

    /**
     * @var array{method: string, user: string, password: ?string, message: ?string, failed: bool}|null
     */
    protected ?array $privilege = null;

    public function __construct(
        protected PrivilegedCommandRunner $privilegedRunner
    ) {}

    /**
     * Connect to the remote server.
     */
    public function connect(Server $server, int $timeout = 10): SSH2
    {
        $this->timeout = $timeout;

        try {
            $ssh = new SSH2($server->ip_address, $server->ssh_port, $this->timeout);

            // Verify the host key BEFORE sending any credentials.
            $hostKey = $this->verifyHostKey($server, $ssh);
        } catch (SshLibraryException $e) {
            // One message for refused, timed out and "not an SSH server": the raw library text
            // (errno, errstr) would turn the connection test into a port scanner for internal hosts.
            throw new SshConnectionException(
                "Could not open an SSH session with {$server->ip_address}:{$server->ssh_port}. The host is unreachable, the port is closed or filtered, or it is not an SSH server.",
                previous: $e,
            );
        }

        $authenticated = false;

        if ($server->auth_type === 'key' && ! empty($server->ssh_private_key)) {
            try {
                $key = $server->ssh_key_passphrase
                    ? PublicKeyLoader::load($server->ssh_private_key, $server->ssh_key_passphrase)
                    : PublicKeyLoader::load($server->ssh_private_key);
            } catch (SshLibraryException $e) {
                throw new SshConnectionException('The SSH private key could not be loaded: unsupported format or wrong passphrase.', previous: $e);
            }

            $authenticated = $ssh->login($server->ssh_username, $key);
        } else {
            $authenticated = $ssh->login($server->ssh_username, $server->ssh_password ?? '');
        }

        if (! $authenticated) {
            throw new SshConnectionException("SSH authentication failed for {$server->ssh_username}@{$server->ip_address}:{$server->ssh_port}. Please check username, password, or SSH private key.");
        }

        $this->trustHostKeyOnFirstUse($server, $hostKey);

        $ssh->setTimeout(max($timeout, self::COMMAND_TIMEOUT_SECONDS));

        $this->ssh = $ssh;
        $this->server = $server;
        $this->privilege = null;
        $this->hostKey = $hostKey;

        return $ssh;
    }

    /**
     * OpenSSH-style fingerprint ("SHA256:...") of a key as returned by getServerPublicHostKey().
     *
     * @return array{algorithm: string, fingerprint: string}
     */
    public static function fingerprint(string $publicHostKey): array
    {
        [$algorithm, $blob] = array_pad(explode(' ', trim($publicHostKey), 2), 2, '');

        return [
            'algorithm' => $algorithm,
            'fingerprint' => 'SHA256:'.rtrim(base64_encode(hash('sha256', (string) base64_decode($blob), true)), '='),
        ];
    }

    /**
     * Compare the presented host key with the trusted one (if any).
     *
     * @return array{algorithm: string, fingerprint: string}
     *
     * @throws HostKeyMismatchException
     */
    public function checkHostKey(Server $server, string $publicHostKey): array
    {
        $hostKey = self::fingerprint($publicHostKey);

        if ($server->ssh_host_key_fingerprint && ! hash_equals($server->ssh_host_key_fingerprint, $hostKey['fingerprint'])) {
            throw new HostKeyMismatchException(
                "{$server->ip_address}:{$server->ssh_port}",
                $server->ssh_host_key_fingerprint,
                $hostKey['fingerprint'],
            );
        }

        return $hostKey;
    }

    /**
     * @return array{algorithm: string, fingerprint: string}
     */
    protected function verifyHostKey(Server $server, SSH2 $ssh): array
    {
        if ($server->ssh_host_key_algorithm) {
            // Prefer the trusted key type so the server presents the same key again.
            // Other algorithms stay allowed: phpseclib reuses this list for RSA user-key signatures.
            $ssh->setPreferredAlgorithms(['hostkey' => array_values(array_unique([
                $server->ssh_host_key_algorithm,
                ...SSH2::getSupportedHostKeyAlgorithms(),
            ]))]);
        }

        $publicHostKey = $ssh->getServerPublicHostKey();

        if (! $publicHostKey) {
            throw new SshConnectionException("Could not verify the SSH host key of {$server->ip_address}:{$server->ssh_port}.");
        }

        return $this->checkHostKey($server, $publicHostKey);
    }

    /**
     * @param  array{algorithm: string, fingerprint: string}  $hostKey
     */
    protected function trustHostKeyOnFirstUse(Server $server, array $hostKey): void
    {
        if (! $server->exists || $server->ssh_host_key_fingerprint) {
            return;
        }

        $server->forceFill([
            'ssh_host_key_algorithm' => $hostKey['algorithm'],
            'ssh_host_key_fingerprint' => $hostKey['fingerprint'],
            'ssh_host_key_trusted_at' => now(),
        ])->saveQuietly();

        // Trust on first use: record which key was accepted, so it can be compared with the server later.
        app(AuditLogger::class)->log('security.host_key_trusted', "Trusted SSH host key {$hostKey['fingerprint']} on first use", $server, [
            'algorithm' => $hostKey['algorithm'],
            'fingerprint' => $hostKey['fingerprint'],
        ]);
    }

    /**
     * Test connection (and root access) without throwing unhandled exceptions.
     *
     * @return array{success: bool, message: string, uptime?: string, os?: string, privilege?: array{method: string, user: string, ok: bool, failed: bool, message: ?string}}
     */
    public function testConnection(Server $server, int $timeout = 7): array
    {
        try {
            $this->connect($server, $timeout);
            $uptime = $this->execute('uptime');
            $os = $this->execute('cat /etc/os-release 2>/dev/null | grep PRETTY_NAME | cut -d= -f2 | tr -d \'"\'');
            $privilege = $this->resolvePrivilege();

            return [
                'success' => true,
                'message' => 'SSH connection established successfully!',
                'uptime' => $uptime,
                'os' => $os ?: 'Linux Server',
                'host_key' => $this->hostKey,
                'privilege' => [
                    'method' => $privilege['method'],
                    'user' => $privilege['user'],
                    'ok' => $privilege['method'] !== 'none',
                    'failed' => $privilege['failed'],
                    'message' => $privilege['message'],
                ],
            ];
        } catch (HostKeyMismatchException $e) {
            return [
                'success' => false,
                'message' => $e->getMessage(),
                'host_key_mismatch' => ['expected' => $e->expectedFingerprint, 'actual' => $e->actualFingerprint],
            ];
        } catch (Exception $e) {
            return [
                'success' => false,
                'message' => UserFacingError::message($e),
            ];
        } finally {
            $this->disconnect();
        }
    }

    /**
     * Test raw credentials from the add/edit form without saving to database.
     *
     * @param  array<string, mixed>  $params
     * @return array{success: bool, message: string, uptime?: string, os?: string, privilege?: array{method: string, user: string, ok: bool, message: ?string}}
     */
    public function testCredentials(array $params): array
    {
        $server = new Server([
            'ip_address' => trim((string) ($params['ip_address'] ?? '')),
            'ssh_port' => (int) ($params['ssh_port'] ?? 22),
            'ssh_username' => trim((string) ($params['ssh_username'] ?? '')),
            'auth_type' => $params['auth_type'] ?? 'password',
            'ssh_password' => $params['ssh_password'] ?? null,
            'ssh_private_key' => $params['ssh_private_key'] ?? null,
            'ssh_key_passphrase' => $params['ssh_key_passphrase'] ?? null,
            'privilege_mode' => $params['privilege_mode'] ?? 'auto',
            'sudo_use_ssh_password' => (bool) ($params['sudo_use_ssh_password'] ?? true),
            'privilege_password' => $params['privilege_password'] ?? null,
            // Present only when testing an existing server against the same target.
            'ssh_host_key_algorithm' => $params['ssh_host_key_algorithm'] ?? null,
            'ssh_host_key_fingerprint' => $params['ssh_host_key_fingerprint'] ?? null,
        ]);

        if ($server->ip_address === '') {
            return ['success' => false, 'message' => 'Host / IP Address is required.'];
        }

        if ($server->ssh_username === '') {
            return ['success' => false, 'message' => 'SSH Username is required.'];
        }

        if ($server->auth_type === 'key' && empty($server->ssh_private_key)) {
            return ['success' => false, 'message' => 'SSH Private Key cannot be empty.'];
        }

        return $this->testConnection($server);
    }

    /**
     * Execute a command as the SSH login user.
     */
    public function execute(string $command): string
    {
        if (! $this->ssh) {
            throw new SshConnectionException('SSH session is not connected.');
        }

        $startedAt = now();
        $output = $this->ssh->exec(self::PATH_PREFIX.$command);

        if ($this->commandTimedOut($startedAt)) {
            // exec() returns what it has and leaves the channel open, which would break the next command.
            $this->ssh->reset(SSH2::CHANNEL_EXEC);

            throw new CommandTimedOutException(self::COMMAND_TIMEOUT_SECONDS, $command);
        }

        return is_string($output) ? trim($output) : '';
    }

    /**
     * phpseclib reports a timeout only through a flag: the (partial) output is returned as if complete.
     * Requiring the full timeout to have elapsed keeps the closing handshake from looking like one.
     */
    protected function commandTimedOut(Carbon $startedAt): bool
    {
        return $this->ssh->isTimeout() && $startedAt->diffInSeconds(now()) >= self::COMMAND_TIMEOUT_SECONDS - 1;
    }

    /**
     * Execute a command as root when root access is available, otherwise as the login user.
     */
    public function executePrivileged(string $command): string
    {
        $privilege = $this->resolvePrivilege();

        if (in_array($privilege['method'], ['sudo', 'su'], true)) {
            $startedAt = now();
            $result = $this->privilegedRunner->run(
                $this->ssh,
                $privilege['method'],
                self::PATH_PREFIX.$command,
                $privilege['password']
            );

            // The runner has already closed its terminal channel; the output is cut off, so refuse it.
            if ($this->commandTimedOut($startedAt)) {
                throw new CommandTimedOutException(self::COMMAND_TIMEOUT_SECONDS, $command);
            }

            return $result['output'];
        }

        return $this->execute($command);
    }

    /**
     * Work out how (and whether) this session can run commands as root.
     *
     * Methods: "root" (already root), "sudo", "su", or "none" (unprivileged).
     *
     * @return array{method: string, user: string, password: ?string, message: ?string, failed: bool}
     */
    public function resolvePrivilege(): array
    {
        if ($this->privilege !== null) {
            return $this->privilege;
        }

        if (! $this->ssh || ! $this->server) {
            throw new SshConnectionException('SSH session is not connected.');
        }

        $user = $this->execute('id -un') ?: $this->server->ssh_username;

        if ($this->execute('id -u') === '0') {
            return $this->privilege = $this->privilegeResult('root', $user);
        }

        $mode = $this->server->privilege_mode ?: 'auto';

        if ($mode === 'auto') {
            if ($this->canElevate('sudo', null)) {
                return $this->privilege = $this->privilegeResult('sudo', $user);
            }

            return $this->privilege = $this->privilegeResult('none', $user, null,
                "User '{$user}' has no passwordless sudo. Choose the sudo or su method in the server settings for a complete scan.");
        }

        $password = $this->server->elevationPassword();

        if ($mode === 'su' && $password === null) {
            return $this->privilege = $this->privilegeResult('none', $user, null,
                'No root password has been set for the su method.', true);
        }

        if ($this->canElevate($mode, $password)) {
            return $this->privilege = $this->privilegeResult($mode, $user, $password);
        }

        $message = $mode === 'su'
            ? 'su login failed: wrong root password or su is not allowed.'
            : "sudo failed: wrong password or user '{$user}' has no sudo rights.";

        return $this->privilege = $this->privilegeResult('none', $user, null, $message, true);
    }

    /**
     * Whether command output shows the command was blocked by missing root privileges.
     */
    public static function isPermissionDenied(string $output): bool
    {
        return (bool) preg_match(
            '/(permission denied|need to be root|must be root|must be run as root|you are not root|operation not permitted|insufficient permissions|not seeing messages from other users)/i',
            $output
        );
    }

    /**
     * Disconnect
     */
    public function disconnect(): void
    {
        if ($this->ssh) {
            $this->ssh->disconnect();
            $this->ssh = null;
        }

        $this->server = null;
        $this->privilege = null;
        $this->hostKey = null;
    }

    public function __destruct()
    {
        $this->disconnect();
    }

    protected function canElevate(string $method, ?string $password): bool
    {
        $result = $this->privilegedRunner->run($this->ssh, $method, 'id -u', $password);

        if (! $result['authenticated']) {
            return false;
        }

        $lines = preg_split('/\n/', $result['output']) ?: [];

        return trim((string) end($lines)) === '0';
    }

    /**
     * @return array{method: string, user: string, password: ?string, message: ?string, failed: bool}
     */
    protected function privilegeResult(string $method, string $user, ?string $password = null, ?string $message = null, bool $failed = false): array
    {
        return [
            'method' => $method,
            'user' => $user,
            'password' => $password,
            'message' => $message,
            'failed' => $failed,
        ];
    }
}
