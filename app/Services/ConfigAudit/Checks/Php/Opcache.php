<?php

namespace App\Services\ConfigAudit\Checks\Php;

use App\Services\ConfigAudit\ConfigCheck;
use App\Services\ConfigAudit\Finding;
use App\Services\ConfigAudit\Reference;
use App\Services\ConfigAudit\ScanFacts;

class Opcache extends ConfigCheck
{
    public function reference(): array
    {
        return Reference::link('PHP manual: OPcache runtime configuration', 'https://www.php.net/manual/en/opcache.configuration.php');
    }

    public function name(): string
    {
        return 'PHP Zend OPcache';
    }

    public function pillar(): string
    {
        return 'performance';
    }

    public function evaluate(ScanFacts $facts): ?Finding
    {
        if (empty($facts->php['installed'])) {
            return null;
        }

        if (! empty($facts->php['opcache_enabled'])) {
            return $this->passed('Active and caching bytecode.');
        }

        return $this->failed('critical', 20, 'OPcache is disabled, resulting in high latency execution.', $this->recommendation(
            'php',
            'critical',
            'Enable PHP Zend OPcache',
            'Zend OPcache is DISABLED! Every single HTTP request forces PHP to recompile scripts from disk, causing massive latency.',
            'opcache.enable = 0 / Off',
            'opcache.enable = 1, opcache.memory_consumption = 128',
            'Improves application response speed by up to 300% (3x faster) and drastically cuts CPU load.',
            $facts->isRhel()
                ? "(rpm -q php-opcache >/dev/null 2>&1 || dnf install -y php-opcache) && sed -i 's/^;\\?opcache.enable=.*/opcache.enable=1/' /etc/php.d/10-opcache.ini && {$facts->phpReloadCommand()}"
                : $facts->phpIniSetCommand('opcache.enable', '1'),
        ));
    }
}
