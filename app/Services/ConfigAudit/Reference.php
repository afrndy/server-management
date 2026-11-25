<?php

namespace App\Services\ConfigAudit;

/**
 * The guideline behind a recommendation, shown as "Source" next to it.
 *
 * CIS control numbers differ per OS and benchmark version, so CIS references name the control topic only.
 */
final class Reference
{
    public const CIS_URL = 'https://www.cisecurity.org/cis-benchmarks';

    public const OWASP_PHP_URL = 'https://cheatsheetseries.owasp.org/cheatsheets/PHP_Configuration_Cheat_Sheet.html';

    public const OPENSSH_URL = 'https://man.openbsd.org/sshd_config';

    public const PHP_FPM_URL = 'https://www.php.net/manual/en/install.fpm.configuration.php';

    public const REDIS_SECURITY_URL = 'https://redis.io/docs/latest/operate/oss_and_stack/management/security/';

    /**
     * @return array{title: string, url: string|null}
     */
    public static function link(string $title, string $url): array
    {
        return ['title' => $title, 'url' => $url];
    }

    /**
     * @return array{title: string, url: string|null}
     */
    public static function cis(string $topic): array
    {
        return self::link("CIS Benchmark for Linux: {$topic}", self::CIS_URL);
    }

    /**
     * A threshold or practice of this application, not taken from a published standard.
     *
     * @return array{title: string, url: string|null}
     */
    public static function internal(string $reason): array
    {
        return ['title' => "Internal rule (no external standard): {$reason}", 'url' => null];
    }

    /**
     * @param  array{title: string, url: string|null}  $reference
     * @return array{reference_title: string, reference_url: string|null}
     */
    public static function columns(array $reference): array
    {
        return ['reference_title' => $reference['title'], 'reference_url' => $reference['url']];
    }
}
