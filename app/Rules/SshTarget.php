<?php

namespace App\Rules;

use Closure;
use Illuminate\Contracts\Validation\ValidationRule;
use Illuminate\Translation\PotentiallyTranslatedString;

/**
 * A host an operator may point SSH at: a plain host name or IP (no "scheme://" for fsockopen),
 * and never this machine, its own containers, link-local/cloud-metadata or multicast addresses.
 * Private LAN ranges stay allowed: managed servers usually live there.
 *
 * A name is checked against what it resolves to now. DNS can change afterwards (rebinding), so this
 * is a guard against mistakes and casual probing, not a substitute for egress firewall rules.
 */
class SshTarget implements ValidationRule
{
    /**
     * Compose service names of this stack and other names that always mean "this machine".
     */
    public const INTERNAL_NAMES = ['localhost', 'mysql', 'app', 'web', 'queue', 'scheduler', 'migrate'];

    /**
     * @param  Closure(string, ?string=): PotentiallyTranslatedString  $fail
     */
    public function validate(string $attribute, mixed $value, Closure $fail): void
    {
        $host = strtolower(trim((string) $value, " \t\n\r\0\x0B[]"));

        if ($host === '' || preg_match('/^[a-z0-9.\-:]+$/', $host) !== 1) {
            $fail('The :attribute must be a host name or IP address.');

            return;
        }

        if (in_array($host, self::INTERNAL_NAMES, true) || str_ends_with($host, '.localhost')) {
            $fail('The :attribute points at this application itself, which is not allowed.');

            return;
        }

        foreach ($this->addressesOf($host) as $address) {
            if (self::isBlockedAddress($address)) {
                $fail('The :attribute resolves to a loopback, link-local or multicast address, which is not allowed.');

                return;
            }
        }
    }

    /**
     * Loopback, unspecified, link-local (incl. cloud metadata 169.254.169.254) and multicast.
     */
    public static function isBlockedAddress(string $address): bool
    {
        $packed = @inet_pton($address);
        if ($packed === false) {
            return false;
        }

        if (strlen($packed) === 16) {
            // IPv4-mapped IPv6 (::ffff:a.b.c.d): judge the embedded IPv4 address.
            if (str_starts_with($packed, str_repeat("\0", 10)."\xff\xff")) {
                return self::isBlockedAddress((string) inet_ntop(substr($packed, 12)));
            }

            $first = ord($packed[0]);
            $second = ord($packed[1]);

            return $packed === str_repeat("\0", 16)            // ::
                || $packed === str_repeat("\0", 15)."\1"       // ::1
                || ($first === 0xFE && ($second & 0xC0) === 0x80) // fe80::/10
                || $first === 0xFF;                            // ff00::/8
        }

        [$a, $b] = [ord($packed[0]), ord($packed[1])];

        return $a === 0          // 0.0.0.0/8
            || $a === 127        // loopback
            || ($a === 169 && $b === 254) // link-local, cloud metadata
            || $a >= 224;        // multicast and reserved
    }

    /**
     * @return array<int, string>
     */
    protected function addressesOf(string $host): array
    {
        if (filter_var($host, FILTER_VALIDATE_IP)) {
            return [$host];
        }

        $addresses = gethostbynamel($host) ?: [];

        foreach (@dns_get_record($host, DNS_AAAA) ?: [] as $record) {
            if (isset($record['ipv6'])) {
                $addresses[] = $record['ipv6'];
            }
        }

        return $addresses;
    }
}
