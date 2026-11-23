<?php

namespace App\Services\ConfigAudit;

use App\Services\ConfigAudit\Checks\Apache;
use App\Services\ConfigAudit\Checks\Database;
use App\Services\ConfigAudit\Checks\Nginx;
use App\Services\ConfigAudit\Checks\Os;
use App\Services\ConfigAudit\Checks\Php;
use App\Services\ConfigAudit\Checks\Tls;
use App\Services\ConfigAudit\Checks\WebServer;

/**
 * Registry of configuration checks. Adding a rule means adding one class here.
 */
class ConfigAuditor
{
    /**
     * @return array<int, ConfigCheck>
     */
    public function checks(): array
    {
        $webServerChecks = [];
        foreach (['nginx', 'apache'] as $server) {
            array_push(
                $webServerChecks,
                new WebServer\FullConfiguration($server),
                new WebServer\TlsProtocols($server),
                new WebServer\SecurityHeaders($server),
                new WebServer\HttpsEnforcement($server),
                new WebServer\DirectoryListing($server),
            );
        }

        $databaseChecks = [];
        foreach (['mysql', 'postgresql', 'redis'] as $engine) {
            array_push(
                $databaseChecks,
                new Database\PublicListener($engine),
                new Database\SettingsReadable($engine),
            );
        }

        return [
            new Nginx\GzipCompression,
            new Nginx\WorkerProcesses,
            new Nginx\WorkerConnections,
            new Nginx\FastcgiBuffers,
            new Nginx\ConfigurationTest,
            new Nginx\ServerTokens,
            new Nginx\HiddenFiles,
            new Apache\MpmMode,
            new Apache\Compression,
            new Apache\KeepAlive,
            new Apache\VersionDisclosure,
            new Apache\TraceMethod,
            new Apache\RequestTimeout,
            ...$webServerChecks,
            new Tls\CertificateExpiry,
            new Php\Opcache,
            new Php\OpcacheSizing,
            new Php\MemoryLimit,
            new Php\FpmPoolConfiguration,
            new Php\FpmPoolSizing,
            new Php\FpmWorkerRecycling,
            new Php\VersionSupport,
            new Php\ExposePhp,
            new Php\DisplayErrors,
            new Php\RemoteInclude,
            new Php\SessionCookieHttpOnly,
            new Php\SessionStrictMode,
            new Php\DangerousFunctions,
            ...$databaseChecks,
            new Database\MysqlAnonymousUsers,
            new Database\MysqlLocalInfile,
            new Database\MysqlBufferPool,
            new Database\PostgresqlTrustAuth,
            new Database\PostgresqlSharedBuffers,
            new Database\RedisPassword,
            new Database\RedisMaxMemory,
            new Os\KernelNetworkSettings,
            new Os\SshExtraHardening,
            new Os\AccountFilePermissions,
            new Os\RiskyAccounts,
            new Os\RiskyServices,
            new Os\SystemServices('updates'),
            new Os\SystemServices('time'),
            new Os\SystemServices('mac'),
            new Os\SystemServices('audit'),
            new Os\SettingsReadable,
        ];
    }

    /**
     * @return array<int, Finding>
     */
    public function run(ScanFacts $facts): array
    {
        $findings = [];
        foreach ($this->checks() as $check) {
            $finding = $check->evaluate($facts);
            if ($finding !== null) {
                $findings[] = $finding;
            }
        }

        return $findings;
    }

    /**
     * @param  'performance'|'security'  $pillar
     * @return array<int, Finding>
     */
    public static function forPillar(array $findings, string $pillar): array
    {
        return array_values(array_filter($findings, fn (Finding $finding): bool => $finding->pillar === $pillar));
    }
}
