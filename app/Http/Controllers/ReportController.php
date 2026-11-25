<?php

namespace App\Http\Controllers;

use App\Models\Server;
use App\Models\ServerRecommendation;
use App\Services\AuditLogger;
use App\Services\ServerScoringService;
use Illuminate\Contracts\View\View;
use Symfony\Component\HttpFoundation\StreamedResponse;

/**
 * Exports of scan results: a printable report per server (save as PDF from the browser's print dialog)
 * and CSV files for spreadsheets. Reports never contain fix commands, credentials or raw log text.
 */
class ReportController extends Controller
{
    public function __construct(
        protected ServerScoringService $scoringService,
        protected AuditLogger $audit,
    ) {}

    /**
     * Printable report of the latest scan of one server.
     */
    public function server(Server $server): View
    {
        $server->load(['latestScan', 'recommendations' => fn ($query) => $query->whereIn('status', [ServerRecommendation::Open, ServerRecommendation::Accepted])]);

        $scan = $server->latestScan;
        $audit = $this->scoringService->auditScan($scan);
        [$recommendations, $exceptions] = $server->recommendations
            ->sortBy(fn ($recommendation): int => ['critical' => 0, 'warning' => 1][$recommendation->severity] ?? 2)
            ->values()
            ->partition(fn (ServerRecommendation $recommendation): bool => $recommendation->isOpen());
        $history = $server->scans()->reorder()->latest('scanned_at')->take(10)->get(['id', 'scanned_at', 'performance_score', 'security_score']);

        $this->audit->log('report.exported', "Opened the printable report of {$server->name}", $server, ['format' => 'html']);

        return view('reports.server', [
            'server' => $server,
            'scan' => $scan,
            'audit' => $audit,
            'recommendations' => $recommendations->values(),
            'exceptions' => $exceptions->values(),
            'history' => $history,
            'generatedAt' => now(),
        ]);
    }

    /**
     * Every check of the latest scan of one server, one row per check.
     */
    public function serverCsv(Server $server): StreamedResponse
    {
        $audit = $this->scoringService->auditScan($server->latestScan()->first());

        $rows = [];
        foreach (['performance' => 'Performance', 'security' => 'Security'] as $pillar => $label) {
            foreach ($audit[$pillar] as $check) {
                $rows[] = [
                    $label,
                    $check['category'] ?? '',
                    $check['name'],
                    self::statusLabel($check['status']),
                    $check['penalty'],
                    $check['detail'],
                ];
            }
        }

        $this->audit->log('report.exported', "Exported the CSV report of {$server->name}", $server, ['format' => 'csv', 'rows' => count($rows)]);

        return $this->csv(
            'server-report-'.str($server->name)->slug().'-'.now()->format('Ymd').'.csv',
            ['Pillar', 'Category', 'Check', 'Status', 'Points', 'Detail'],
            $rows
        );
    }

    /**
     * One row per server: scores, grade and number of open recommendations.
     */
    public function fleetCsv(): StreamedResponse
    {
        $servers = Server::with('latestScan')
            ->withCount([
                'recommendations as open_critical' => fn ($query) => $query->open()->where('severity', 'critical'),
                'recommendations as open_warning' => fn ($query) => $query->open()->where('severity', 'warning'),
            ])
            ->orderBy('name')
            ->get();

        $rows = $servers->map(fn (Server $server): array => [
            $server->name,
            $server->ip_address,
            $server->os_info ?? '',
            $server->web_server_type ?? '',
            $server->status,
            $server->last_scanned_at?->toDateTimeString() ?? 'Never',
            $server->last_scanned_at ? $server->grade['grade'] : 'N/A',
            $server->last_scanned_at ? $server->overall_score : '',
            $server->last_scanned_at ? $server->performance_score : '',
            $server->last_scanned_at ? $server->security_score : '',
            $server->open_critical,
            $server->open_warning,
        ])->all();

        $this->audit->log('report.exported', 'Exported the fleet summary as CSV', metadata: ['format' => 'csv', 'servers' => count($rows)]);

        return $this->csv(
            'fleet-summary-'.now()->format('Ymd').'.csv',
            ['Server', 'IP address', 'OS', 'Web server', 'Status', 'Last scan', 'Grade', 'Overall score', 'Performance score', 'Security score', 'Open critical', 'Open warnings'],
            $rows
        );
    }

    /**
     * @param  array<int, string>  $header
     * @param  array<int, array<int, mixed>>  $rows
     */
    protected function csv(string $filename, array $header, array $rows): StreamedResponse
    {
        return response()->streamDownload(function () use ($header, $rows): void {
            $out = fopen('php://output', 'w');
            // The byte order mark makes Excel read the file as UTF-8.
            fwrite($out, "\xEF\xBB\xBF");
            fputcsv($out, $header, ',', '"', '');
            foreach ($rows as $row) {
                fputcsv($out, array_map(self::safeCell(...), $row), ',', '"', '');
            }
            fclose($out);
        }, $filename, ['Content-Type' => 'text/csv; charset=UTF-8']);
    }

    /**
     * Spreadsheet programs run cells that start with = + - @ as formulas, and some of this text
     * comes from the scanned servers. A leading apostrophe keeps it as plain text.
     * Real numbers (such as -20 points) are ours and stay as they are.
     */
    public static function safeCell(mixed $value): string
    {
        if (is_int($value) || is_float($value)) {
            return (string) $value;
        }

        $text = (string) $value;

        return $text !== '' && str_contains("=+-@\t\r", $text[0]) ? "'".$text : $text;
    }

    public static function statusLabel(string $status): string
    {
        return match ($status) {
            'passed' => 'Passed',
            'info' => 'Advisory',
            'warning' => 'Warning',
            'critical' => 'Critical',
            'unknown' => 'Not verified',
            default => ucfirst($status),
        };
    }
}
