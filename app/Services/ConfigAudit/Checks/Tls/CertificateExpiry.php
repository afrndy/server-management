<?php

namespace App\Services\ConfigAudit\Checks\Tls;

use App\Services\ConfigAudit\ConfigCheck;
use App\Services\ConfigAudit\Finding;
use App\Services\ConfigAudit\Reference;
use App\Services\ConfigAudit\ScanFacts;
use Carbon\Carbon;

/**
 * Days left are computed at audit time, so the scoring page counts down between scans.
 */
class CertificateExpiry extends ConfigCheck
{
    public function reference(): array
    {
        return Reference::link('Let\'s Encrypt integration guide: renewal timing', 'https://letsencrypt.org/docs/integration-guide/');
    }

    public function name(): string
    {
        return 'TLS Certificate Expiry';
    }

    public function pillar(): string
    {
        return 'security';
    }

    public function evaluate(ScanFacts $facts): ?Finding
    {
        $certificates = [
            ...array_values((array) ($facts->nginx['certificates'] ?? [])),
            ...array_values((array) ($facts->apache['certificates'] ?? [])),
        ];
        if ($certificates === []) {
            return null;
        }

        $readable = array_values(array_filter($certificates, fn ($certificate): bool => is_array($certificate) && ! empty($certificate['expires_at'])));
        if ($readable === []) {
            return $this->unverified('The certificate files referenced by the web server could not be read (requires root access).');
        }

        $now = Carbon::now();
        foreach ($readable as $index => $certificate) {
            $readable[$index]['days_left'] = (int) floor($now->diffInDays(Carbon::parse($certificate['expires_at']), false));
        }
        usort($readable, fn (array $a, array $b): int => $a['days_left'] <=> $b['days_left']);

        $soonest = $readable[0];
        $daysLeft = $soonest['days_left'];
        $label = $soonest['path'].(! empty($soonest['sites']) ? ' ('.self::summarize($soonest['sites'], 2).')' : '');
        $expiry = Carbon::parse($soonest['expires_at'])->format('j M Y');

        if ($daysLeft >= 30) {
            return $this->passed(count($readable)." certificate(s) valid; the first expires on {$expiry} ({$daysLeft} days).");
        }

        [$status, $deduction, $summary] = match (true) {
            $daysLeft < 0 => ['critical', 20, "Certificate EXPIRED on {$expiry}: {$label}."],
            $daysLeft < 14 => ['critical', 15, "Certificate expires in {$daysLeft} day(s) on {$expiry}: {$label}."],
            default => ['warning', 5, "Certificate expires in {$daysLeft} days on {$expiry}: {$label}."],
        };

        $expiring = array_map(fn (array $certificate): string => $certificate['path'], array_filter($readable, fn (array $certificate): bool => $certificate['days_left'] < 30));

        return $this->failed($status, $deduction, $summary, $this->recommendation(
            'tls',
            $status,
            $daysLeft < 0 ? 'Renew Expired TLS Certificate' : 'Renew TLS Certificate Before It Expires',
            ($daysLeft < 0 ? 'Browsers already block the site with a full-page security warning. ' : 'Automatic renewal does not seem to be working, or the certificate is not managed by certbot. ')
                .'Affected: '.self::summarize($expiring, 3).'.',
            "Expires {$expiry}",
            'Renewed automatically, > 30 days of validity',
            'Keeps HTTPS sites reachable; an expired certificate makes browsers and API clients refuse the connection.',
            "certbot certificates\ncertbot renew\nsystemctl list-timers | grep -i certbot || echo 'No certbot timer: enable it with systemctl enable --now certbot.timer (or snap.certbot.renew.timer)'",
        ));
    }
}
