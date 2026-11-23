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
     * @param  array<string, mixed>  $database
     * @param  array<string, mixed>  $hardening
     */
    public function __construct(
        public readonly array $system,
        public readonly array $nginx,
        public readonly array $apache,
        public readonly array $php,
        public readonly array $database = [],
        public readonly array $hardening = [],
    ) {}

    /**
     * False for scans made before the OS hardening checks existed.
     */
    public function hasHardeningData(): bool
    {
        return $this->hardening !== [];
    }

    /**
     * Command that installs a package with the package manager of this OS family.
     */
    public function installCommand(string $debianPackage, string $rhelPackage): string
    {
        return $this->isRhel() ? "dnf install -y {$rhelPackage}" : "apt-get install -y {$debianPackage}";
    }

    /**
     * Reload command of the SSH daemon, whose service is called ssh or sshd depending on the distribution.
     */
    public function sshReloadCommand(): string
    {
        return $this->isRhel() ? 'sshd -t && systemctl reload sshd' : 'sshd -t && (systemctl reload ssh || systemctl reload sshd)';
    }

    /**
     * Fix command that sets sshd options in a drop-in that sorts first.
     *
     * sshd keeps the first value it sees, and the Include of sshd_config.d sits at the top of sshd_config.
     * So editing sshd_config alone loses to drop-ins such as 01-permitrootlogin.conf (RHEL 9 installer)
     * or 50-cloud-init.conf. Directive names and values must be constants, never server data.
     *
     * @param  array<string, string>  $directives
     */
    public function sshDropInCommand(array $directives): string
    {
        $file = '/etc/ssh/sshd_config.d/00-server-hardening.conf';
        $commands = [
            'mkdir -p /etc/ssh/sshd_config.d',
            "(grep -qiE '^Include[[:space:]]+/etc/ssh/sshd_config.d' /etc/ssh/sshd_config || sed -i '1i Include /etc/ssh/sshd_config.d/*.conf' /etc/ssh/sshd_config)",
            "touch {$file}",
        ];
        foreach ($directives as $name => $value) {
            $commands[] = "sed -i '/^{$name}[[:space:]]/Id' {$file}";
            $commands[] = "echo '{$name} {$value}' >> {$file}";
        }
        $commands[] = $this->sshReloadCommand();

        return implode(' && ', $commands);
    }

    /**
     * Parsed data of one database engine; installed is false for scans made before database checks existed.
     *
     * @param  'mysql'|'postgresql'|'redis'  $engine
     * @return array<string, mixed>
     */
    public function databaseEngine(string $engine): array
    {
        $data = $this->database[$engine] ?? [];

        return is_array($data) && ! empty($data['installed']) ? $data : ['installed' => false];
    }

    /**
     * @param  'mysql'|'postgresql'|'redis'  $engine
     * @return 'public'|'local'|null
     */
    public function databaseExposure(string $engine): ?string
    {
        return $this->database['exposure'][$engine] ?? null;
    }

    /**
     * Restart command of the database service, which differs by distribution and fork.
     *
     * @param  'mysql'|'postgresql'|'redis'  $engine
     */
    public function databaseRestartCommand(string $engine): string
    {
        return match ($engine) {
            'mysql' => 'systemctl restart mariadb || systemctl restart mysql || systemctl restart mysqld',
            'postgresql' => 'systemctl restart postgresql',
            'redis' => 'systemctl restart redis-server || systemctl restart redis',
        };
    }

    /**
     * Shell commands that (re)write [mysqld] options in a dedicated drop-in loaded after the defaults, then restart.
     *
     * @param  array<string, string>  $options  option name => value
     */
    public function mysqlDropInCommand(array $options): string
    {
        $dir = $this->isRhel() ? '/etc/my.cnf.d' : '/etc/mysql/conf.d';
        $file = "{$dir}/zz-server-hardening.cnf";
        $commands = ["mkdir -p {$dir}", "touch {$file}", "(grep -q '^\\[mysqld\\]' {$file} || echo '[mysqld]' >> {$file})"];

        foreach ($options as $name => $value) {
            $commands[] = "sed -i '/^{$name}[[:space:]]*=/d' {$file}";
            $commands[] = "echo '{$name} = {$value}' >> {$file}";
        }
        $commands[] = '('.$this->databaseRestartCommand('mysql').')';

        return implode(' && ', $commands);
    }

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
