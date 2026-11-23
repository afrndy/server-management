<?php

namespace Tests\Unit\Services\ConfigAudit;

use App\Services\ConfigAudit\Parsers\PhpRuntimeParser;
use PHPUnit\Framework\TestCase;

class PhpRuntimeParserTest extends TestCase
{
    protected const FPM_OUTPUT = <<<'OUT'
@@sapi fpm
PHP 8.3.6 (fpm-fcgi) (built: Apr 15 2024 19:21:47)
@@ini
memory_limit => 256M => 256M
expose_php => On => On
display_errors => Off => Off
disable_functions => no value => no value
opcache.enable => On => On
@@pools
[23-Nov-2026 10:00:00] NOTICE: [global]
[23-Nov-2026 10:00:00] NOTICE: 	error_log = /var/log/php8.3-fpm.log
[23-Nov-2026 10:00:00] NOTICE: [www]
[23-Nov-2026 10:00:00] NOTICE: 	pm = dynamic
[23-Nov-2026 10:00:00] NOTICE: 	pm.max_children = 5
[23-Nov-2026 10:00:00] NOTICE: 	pm.max_requests = 0
[23-Nov-2026 10:00:00] NOTICE: 	env[DB_PASSWORD] = hunter2
[23-Nov-2026 10:00:00] NOTICE: configuration file /etc/php/8.3/fpm/php-fpm.conf test is successful
@@processes
4 204800
@@saturation
3
OUT;

    public function test_reads_fpm_ini_pools_and_worker_memory(): void
    {
        $php = (new PhpRuntimeParser)->parse(self::FPM_OUTPUT);

        $this->assertTrue($php['installed']);
        $this->assertSame('8.3.6', $php['version']);
        $this->assertSame('fpm', $php['ini_source']);
        $this->assertTrue($php['opcache_enabled']);
        $this->assertSame('256M', $php['memory_limit']);
        $this->assertSame('', $php['ini']['disable_functions']);
        $this->assertTrue($php['fpm_active']);
        $this->assertSame([['name' => 'www', 'pm' => 'dynamic', 'pm.max_children' => '5', 'pm.max_requests' => '0']], $php['fpm']['pools']);
        $this->assertSame(50.0, $php['fpm']['avg_process_mb']);
        $this->assertSame(3, $php['fpm']['max_children_reached']);
    }

    public function test_pool_environment_values_are_never_kept(): void
    {
        $this->assertStringNotContainsString('hunter2', json_encode((new PhpRuntimeParser)->parse(self::FPM_OUTPUT)));
    }

    public function test_pools_are_unknown_when_fpm_config_test_could_not_run(): void
    {
        $output = "@@sapi fpm\nPHP 8.3.6 (fpm-fcgi)\n@@ini\n@@pools\nERROR: failed to open error_log (/var/log/php8.3-fpm.log): Permission denied (13)\n@@processes\n0 0\n@@saturation\n0\n";

        $php = (new PhpRuntimeParser)->parse($output);

        $this->assertNull($php['fpm']['pools']);
        $this->assertNull($php['fpm']['avg_process_mb']);
        $this->assertFalse($php['fpm_active']);
    }

    public function test_falls_back_to_cli_without_fpm_details(): void
    {
        $php = (new PhpRuntimeParser)->parse("@@sapi cli\nPHP 8.2.10 (cli)\n@@ini\nopcache.enable => Off => Off\n@@processes\n0 0\n@@saturation\n0\n");

        $this->assertSame('cli', $php['ini_source']);
        $this->assertSame('8.2.10', $php['version']);
        $this->assertFalse($php['opcache_enabled']);
        $this->assertNull($php['fpm']);
    }

    public function test_no_php_found(): void
    {
        $this->assertSame(['installed' => false, 'version' => 'Not Installed'], (new PhpRuntimeParser)->parse("@@processes\n0 0\n@@saturation\n0\n"));
    }
}
