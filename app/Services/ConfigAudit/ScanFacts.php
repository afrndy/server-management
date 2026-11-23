<?php

namespace App\Services\ConfigAudit;

/**
 * Parsed scan data handed to every configuration check, plus the OS-specific
 * paths and commands the checks need to build fix commands.
 */
final class ScanFacts
{
    /**
     * @param  array<string, mixed>  $system
     * @param  array<string, mixed>  $nginx
     * @param  array<string, mixed>  $apache
     * @param  array<string, mixed>  $php
     */
    public function __construct(
        public readonly array $system,
        public readonly array $nginx,
        public readonly array $apache,
        public readonly array $php,
    ) {}

    /**
     * Scans made before OS detection existed were all treated as Debian/Ubuntu.
     */
    public function isRhel(): bool
    {
        return ($this->system['os_family'] ?? 'debian') === 'rhel';
    }

    public function ramTotalMb(): int
    {
        return (int) ($this->system['ram_total_mb'] ?? 0);
    }

    public function ramUsedMb(): int
    {
        return (int) ($this->system['ram_used_mb'] ?? 0);
    }

    public function cpuCores(): int
    {
        return max(1, (int) ($this->system['cpu_cores'] ?? 1));
    }

    /**
     * @param  'nginx'|'apache'  $server
     * @return array<string, mixed>
     */
    public function webServer(string $server): array
    {
        return $server === 'nginx' ? $this->nginx : $this->apache;
    }

    /**
     * True when the full effective configuration of the web server was read and parsed.
     *
     * @param  'nginx'|'apache'  $server
     */
    public function hasFullConfig(string $server): bool
    {
        $config = $this->webServer($server);

        return ! empty($config['installed']) && ($config['full_config_read'] ?? null) === true;
    }

    /**
     * @param  'nginx'|'apache'  $server
     */
    public function reloadCommand(string $server): string
    {
        if ($server === 'nginx') {
            return 'nginx -t && systemctl reload nginx';
        }

        return $this->isRhel() ? 'httpd -t && systemctl reload httpd' : 'apache2ctl -t && systemctl reload apache2';
    }

    /**
     * Shell commands that (re)write Apache directives in a dedicated drop-in loaded after the defaults.
     *
     * @param  array<string, string>  $directives  directive name => value
     */
    public function apacheDropInCommand(array $directives): string
    {
        $file = $this->isRhel() ? '/etc/httpd/conf.d/zz-server-hardening.conf' : '/etc/apache2/conf-available/zz-server-hardening.conf';
        $commands = ["touch {$file}"];

        foreach ($directives as $name => $value) {
            $commands[] = "sed -i '/^{$name}[[:space:]]/Id' {$file}";
            $commands[] = "echo '{$name} {$value}' >> {$file}";
        }

        if (! $this->isRhel()) {
            $commands[] = 'a2enconf -q zz-server-hardening';
        }
        $commands[] = $this->reloadCommand('apache');

        return implode(' && ', $commands);
    }

    /**
     * "8.3" from "8.3.6", or null when unknown.
     */
    public function phpMinorVersion(): ?string
    {
        return preg_match('/^(\d+\.\d+)/', (string) ($this->php['version'] ?? ''), $m) ? $m[1] : null;
    }

    public function phpIniSource(): string
    {
        return ($this->php['ini_source'] ?? 'fpm') === 'cli' ? 'cli' : 'fpm';
    }

    /**
     * The php.ini file that the scanned PHP runtime loads.
     */
    public function phpIniPath(): string
    {
        if ($this->isRhel()) {
            return '/etc/php.ini';
        }

        $sapi = $this->phpIniSource() === 'cli' ? 'cli' : 'fpm';

        return '/etc/php/'.($this->phpMinorVersion() ?? '*')."/{$sapi}/php.ini";
    }

    public function phpReloadCommand(): string
    {
        if ($this->phpIniSource() === 'cli') {
            return ! empty($this->apache['installed']) ? 'systemctl reload '.($this->isRhel() ? 'httpd' : 'apache2') : 'true';
        }

        return $this->isRhel() ? 'systemctl reload php-fpm' : 'systemctl reload php'.($this->phpMinorVersion() ?? '*').'-fpm';
    }

    /**
     * Set one php.ini directive (uncommenting it when needed) and reload PHP.
     */
    public function phpIniSetCommand(string $key, string $value): string
    {
        $pattern = str_replace('.', '\.', $key);

        return "sed -i -E 's/^[;[:space:]]*{$pattern}[[:space:]]*=.*/{$key} = {$value}/' {$this->phpIniPath()} && {$this->phpReloadCommand()}";
    }

    /**
     * Pool directories searched when a pool file has to be edited.
     */
    public function phpFpmPoolGlob(): string
    {
        return $this->isRhel() ? '/etc/php-fpm.d/*.conf' : '/etc/php/'.($this->phpMinorVersion() ?? '*').'/fpm/pool.d/*.conf';
    }
}
