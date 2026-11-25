<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Server Report - {{ $server->name }}</title>
    <style>
        * { box-sizing: border-box; }
        body { font-family: -apple-system, "Segoe UI", Roboto, Arial, sans-serif; color: #212529; margin: 0; background: #f3f3f9; font-size: 13px; line-height: 1.45; }
        .page { max-width: 900px; margin: 0 auto; padding: 24px; background: #fff; }
        h1 { font-size: 22px; margin: 0 0 4px; }
        h2 { font-size: 15px; margin: 26px 0 8px; padding-bottom: 4px; border-bottom: 2px solid #405189; color: #405189; }
        .muted { color: #6c757d; }
        .toolbar { max-width: 900px; margin: 0 auto; padding: 12px 24px 0; display: flex; justify-content: flex-end; gap: 8px; }
        .toolbar button, .toolbar a { font: inherit; padding: 6px 14px; border: 1px solid #405189; background: #405189; color: #fff; border-radius: 4px; cursor: pointer; text-decoration: none; }
        .toolbar a { background: #fff; color: #405189; }
        .scores { display: flex; gap: 12px; margin: 14px 0; }
        .score { flex: 1; border: 1px solid #dee2e6; border-radius: 6px; padding: 10px; text-align: center; }
        .score .value { font-size: 26px; font-weight: 700; }
        .score .label { font-size: 11px; text-transform: uppercase; letter-spacing: .05em; color: #6c757d; }
        table { width: 100%; border-collapse: collapse; margin-bottom: 6px; }
        th, td { text-align: left; padding: 5px 8px; border-bottom: 1px solid #e9ecef; vertical-align: top; }
        th { font-size: 11px; text-transform: uppercase; letter-spacing: .04em; color: #6c757d; background: #f8f9fa; }
        td.num, th.num { text-align: right; white-space: nowrap; }
        .badge { display: inline-block; padding: 1px 8px; border-radius: 10px; font-size: 11px; font-weight: 600; white-space: nowrap; }
        .passed { background: #d6f3ee; color: #067a68; }
        .info { background: #d9ecf8; color: #1d6f9c; }
        .warning { background: #fdf0d3; color: #946200; }
        .critical { background: #fbdcd5; color: #b0381f; }
        .unknown { background: #e9ecef; color: #495057; }
        .rec { border: 1px solid #dee2e6; border-left-width: 4px; border-radius: 4px; padding: 8px 12px; margin-bottom: 8px; page-break-inside: avoid; }
        .rec.critical { border-left-color: #f06548; background: #fff; }
        .rec.warning { border-left-color: #f7b84b; background: #fff; }
        .rec .title { font-weight: 600; }
        .kv { display: grid; grid-template-columns: 150px 1fr; gap: 2px 10px; }
        .footer { margin-top: 30px; font-size: 11px; color: #6c757d; border-top: 1px solid #dee2e6; padding-top: 8px; }
        @media print {
            body { background: #fff; font-size: 11.5px; }
            .toolbar { display: none; }
            .page { max-width: none; padding: 0; }
            h2 { page-break-after: avoid; }
            tr { page-break-inside: avoid; }
        }
    </style>
</head>
<body>
@php
    $grade = $server->grade;
    $statusClass = fn (string $status): string => in_array($status, ['passed', 'info', 'warning', 'critical', 'unknown'], true) ? $status : 'unknown';
    $statusLabel = fn (string $status): string => \App\Http\Controllers\ReportController::statusLabel($status);
    $system = $scan?->system_config ?? [];
@endphp

<div class="toolbar">
    <a href="{{ route('scoring.show', $server) }}">Back</a>
    <button type="button" onclick="window.print()">Print / Save as PDF</button>
</div>

<div class="page">
    <h1>Server report: {{ $server->name }}</h1>
    <div class="muted">
        {{ $server->ip_address }} &middot; {{ $server->os_info ?? 'Linux' }} &middot; Web server: {{ strtoupper($server->web_server_type ?? 'none') }}
    </div>
    <div class="muted">
        @if($scan)
            Based on the scan of {{ $scan->scanned_at->format('Y-m-d H:i') }}.
        @else
            This server has not been scanned yet.
        @endif
        Generated {{ $generatedAt->format('Y-m-d H:i') }} by {{ auth()->user()->name }}.
    </div>

    @if($scan)
        <div class="scores">
            <div class="score"><div class="value">{{ $grade['grade'] }}</div><div class="label">Grade &middot; {{ $grade['label'] }}</div></div>
            <div class="score"><div class="value">{{ $server->overall_score }}</div><div class="label">Overall score</div></div>
            <div class="score"><div class="value">{{ $server->performance_score ?? 0 }}</div><div class="label">Performance</div></div>
            <div class="score"><div class="value">{{ $server->security_score ?? 0 }}</div><div class="label">Security</div></div>
        </div>

        <h2>Server</h2>
        <div class="kv">
            <div class="muted">CPU cores</div><div>{{ $system['cpu_cores'] ?? '-' }}</div>
            <div class="muted">Memory</div><div>{{ $system['ram_used_mb'] ?? '-' }} / {{ $system['ram_total_mb'] ?? '-' }} MB used</div>
            <div class="muted">Disk</div><div>{{ $system['disk_used_gb'] ?? '-' }} / {{ $system['disk_total_gb'] ?? '-' }} GB used ({{ $system['disk_percent'] ?? '-' }})</div>
            <div class="muted">Uptime</div><div>{{ $system['uptime'] ?? '-' }}</div>
            <div class="muted">Load average</div><div>{{ $system['load_average'] ?? '-' }}</div>
        </div>

        @if(! empty($scan->incomplete_checks))
            <h2>Not verified</h2>
            <p class="muted">These checks could not be completed, mostly because root access is missing (for MySQL/MariaDB: the database refused the root login). They did not change the score.</p>
            <ul>
                @foreach($scan->incomplete_checks as $item)
                    <li>{{ $item }}</li>
                @endforeach
            </ul>
        @endif

        @foreach(['security' => 'Security checks', 'performance' => 'Performance checks'] as $pillar => $heading)
            <h2>{{ $heading }}</h2>
            <table>
                <thead><tr><th>Check</th><th>Status</th><th class="num">Points</th><th>Detail</th></tr></thead>
                <tbody>
                @forelse($audit[$pillar] as $check)
                    <tr>
                        <td>{{ $check['name'] }}</td>
                        <td><span class="badge {{ $statusClass($check['status']) }}">{{ $statusLabel($check['status']) }}</span></td>
                        <td class="num">{{ $check['penalty'] === 0 ? '-' : $check['penalty'] }}</td>
                        <td>{{ $check['detail'] }}</td>
                    </tr>
                @empty
                    <tr><td colspan="4" class="muted">No checks.</td></tr>
                @endforelse
                </tbody>
            </table>
        @endforeach

        <h2>Open recommendations ({{ $recommendations->count() }})</h2>
        @forelse($recommendations as $recommendation)
            <div class="rec {{ $statusClass($recommendation->severity) }}">
                <div class="title"><span class="badge {{ $statusClass($recommendation->severity) }}">{{ strtoupper($recommendation->severity) }}</span> {{ $recommendation->title }}</div>
                <div>{{ $recommendation->description }}</div>
                <div class="kv" style="margin-top:4px;">
                    <div class="muted">Now</div><div>{{ $recommendation->current_value }}</div>
                    <div class="muted">Recommended</div><div>{{ $recommendation->recommended_value }}</div>
                    <div class="muted">Benefit</div><div>{{ $recommendation->impact }}</div>
                    @if($recommendation->reference_title)
                        <div class="muted">Source</div><div>{{ $recommendation->reference_title }}@if($recommendation->reference_url) ({{ $recommendation->reference_url }})@endif</div>
                    @endif
                </div>
            </div>
        @empty
            <p class="muted">No open recommendations.</p>
        @endforelse

        @if($exceptions->isNotEmpty())
            <h2>Accepted exceptions ({{ $exceptions->count() }})</h2>
            <p class="muted">Findings left as they are on purpose. The risk remains and still counts in the score.</p>
            @foreach($exceptions as $exception)
                <div class="rec {{ $statusClass($exception->severity) }}">
                    <div class="title"><span class="badge {{ $statusClass($exception->severity) }}">{{ strtoupper($exception->severity) }}</span> {{ $exception->title }}</div>
                    <div class="kv" style="margin-top:4px;">
                        <div class="muted">Reason</div><div>{{ $exception->exception_reason }}</div>
                        <div class="muted">Review on</div><div>{{ $exception->review_at?->format('Y-m-d') ?? 'No review date' }}</div>
                    </div>
                </div>
            @endforeach
        @endif

        @if($history->count() > 1)
            <h2>Recent scans</h2>
            <table>
                <thead><tr><th>Scanned at</th><th class="num">Performance</th><th class="num">Security</th></tr></thead>
                <tbody>
                @foreach($history as $past)
                    <tr>
                        <td>{{ $past->scanned_at->format('Y-m-d H:i') }}</td>
                        <td class="num">{{ $past->performance_score ?? '-' }}</td>
                        <td class="num">{{ $past->security_score ?? '-' }}</td>
                    </tr>
                @endforeach
                </tbody>
            </table>
        @endif
    @endif

    <div class="footer">
        This report lists findings and recommended values only. Fix commands, credentials and raw logs are not included.
    </div>
</div>
</body>
</html>
