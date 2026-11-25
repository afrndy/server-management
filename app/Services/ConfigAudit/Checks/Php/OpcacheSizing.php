<?php

namespace App\Services\ConfigAudit\Checks\Php;

use App\Services\ConfigAudit\ConfigCheck;
use App\Services\ConfigAudit\Finding;
use App\Services\ConfigAudit\Reference;
use App\Services\ConfigAudit\ScanFacts;

/**
 * Framework apps (Laravel, Symfony, WordPress with plugins) easily exceed the default
 * OPcache limits, after which scripts silently stop being cached.
 */
class OpcacheSizing extends ConfigCheck
{
    protected const MIN_MEMORY_MB = 128;

    protected const MIN_FILES = 10000;

    public function reference(): array
    {
        return Reference::link('PHP manual: OPcache runtime configuration', 'https://www.php.net/manual/en/opcache.configuration.php');
    }

    public function name(): string
    {
        return 'PHP OPcache Sizing';
    }

    public function pillar(): string
    {
        return 'performance';
    }

    public function evaluate(ScanFacts $facts): ?Finding
    {
        $ini = (array) ($facts->php['ini'] ?? []);

        if (empty($facts->php['opcache_enabled']) || ! isset($ini['opcache.memory_consumption'], $ini['opcache.max_accelerated_files'])) {
            return null;
        }

        $memory = (int) $ini['opcache.memory_consumption'];
        $files = (int) $ini['opcache.max_accelerated_files'];

        if ($memory >= self::MIN_MEMORY_MB && $files >= self::MIN_FILES) {
            return $this->passed("opcache.memory_consumption={$memory}M, max_accelerated_files={$files}.");
        }

        $ini = $facts->isRhel() ? '/etc/php.d/10-opcache.ini' : $facts->phpIniPath();

        return $this->failed('warning', 5, "OPcache is small (memory {$memory}M, {$files} files).", $this->recommendation(
            'php',
            'warning',
            'Increase OPcache Memory and File Limits',
            "OPcache has {$memory} MB and room for {$files} scripts. A framework application with its vendor directory usually needs more; once full, new scripts are compiled on every request again.",
            "opcache.memory_consumption={$memory}; opcache.max_accelerated_files={$files}",
            'opcache.memory_consumption=256; opcache.max_accelerated_files=20000; opcache.interned_strings_buffer=16',
            'Keeps the whole application cached, avoiding sudden latency spikes when the cache fills up.',
            "sed -i -E -e 's/^[;[:space:]]*opcache\\.memory_consumption[[:space:]]*=.*/opcache.memory_consumption=256/' "
                ."-e 's/^[;[:space:]]*opcache\\.max_accelerated_files[[:space:]]*=.*/opcache.max_accelerated_files=20000/' "
                ."-e 's/^[;[:space:]]*opcache\\.interned_strings_buffer[[:space:]]*=.*/opcache.interned_strings_buffer=16/' {$ini} && {$facts->phpReloadCommand()}",
        ));
    }
}
