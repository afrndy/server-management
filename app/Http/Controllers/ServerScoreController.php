<?php

namespace App\Http\Controllers;

use App\Models\Server;
use App\Services\ServerScoringService;
use Illuminate\Http\Request;

class ServerScoreController extends Controller
{
    public function __construct(
        protected ServerScoringService $scoringService
    ) {}

    /**
     * Display a listing of servers with their scores, grades, and audit breakdowns.
     */
    public function index(Request $request)
    {
        $allServers = Server::with(['latestScan'])->get();

        $totalServers = $allServers->count();
        $scannedServers = $allServers->whereNotNull('last_scanned_at');
        $scannedCount = $scannedServers->count();

        $avgPerfScore = $scannedCount > 0 ? (int) round($scannedServers->avg('performance_score')) : 0;
        $avgSecScore = $scannedCount > 0 ? (int) round($scannedServers->avg('security_score')) : 0;
        $avgOverallScore = $scannedCount > 0 ? (int) round(($avgPerfScore + $avgSecScore) / 2) : 0;

        // Grade Distribution
        $countGradeA = 0;
        $countGradeB = 0;
        $countGradeC = 0;
        $countGradeD = 0;
        $countUnscanned = 0;

        foreach ($allServers as $s) {
            if (! $s->last_scanned_at) {
                $countUnscanned++;
            } else {
                $score = $s->overall_score;
                if ($score >= 80) {
                    $countGradeA++;
                } elseif ($score >= 70) {
                    $countGradeB++;
                } elseif ($score >= 55) {
                    $countGradeC++;
                } else {
                    $countGradeD++;
                }
            }
        }

        // Filter & Sort Query
        $query = Server::with(['latestScan', 'recommendations' => function ($q) {
            $q->where('is_resolved', false);
        }]);

        if ($request->filled('search')) {
            $search = $request->search;
            $query->where(function ($q) use ($search) {
                $q->where('name', 'like', "%{$search}%")
                    ->orWhere('ip_address', 'like', "%{$search}%")
                    ->orWhere('os_info', 'like', "%{$search}%");
            });
        }

        if ($request->filled('web_server')) {
            $query->where('web_server_type', $request->web_server);
        }

        $servers = $query->get();

        // Filter by grade in memory if requested
        if ($request->filled('grade')) {
            $gradeFilter = strtoupper($request->grade);
            $servers = $servers->filter(function ($s) use ($gradeFilter) {
                if ($gradeFilter === 'UNSCANNED') {
                    return $s->last_scanned_at === null;
                }
                if ($gradeFilter === 'A') {
                    return $s->overall_score >= 80;
                }
                if ($gradeFilter === 'B') {
                    return $s->overall_score >= 70 && $s->overall_score < 80;
                }
                if ($gradeFilter === 'C') {
                    return $s->overall_score >= 55 && $s->overall_score < 70;
                }
                if ($gradeFilter === 'D') {
                    return $s->last_scanned_at !== null && $s->overall_score < 55;
                }

                return true;
            });
        }

        // Sorting
        $sort = $request->get('sort', 'lowest_score');
        switch ($sort) {
            case 'highest_score':
                $servers = $servers->sortByDesc(fn ($s) => $s->overall_score);
                break;
            case 'lowest_perf':
                $servers = $servers->sortBy(fn ($s) => $s->performance_score ?? 0);
                break;
            case 'lowest_sec':
                $servers = $servers->sortBy(fn ($s) => $s->security_score ?? 0);
                break;
            case 'name_asc':
                $servers = $servers->sortBy('name');
                break;
            case 'lowest_score':
            default:
                // Scanned with lowest score first, unscanned at bottom
                $servers = $servers->sortBy([
                    fn ($a, $b) => ($a->last_scanned_at ? 0 : 1) <=> ($b->last_scanned_at ? 0 : 1),
                    fn ($a, $b) => $a->overall_score <=> $b->overall_score,
                ]);
                break;
        }

        // Attach audit breakdowns
        foreach ($servers as $server) {
            $server->auditBreakdown = $this->scoringService->auditScan($server->latestScan);
        }

        return view('scoring.index', compact(
            'servers',
            'totalServers',
            'scannedCount',
            'avgPerfScore',
            'avgSecScore',
            'avgOverallScore',
            'countGradeA',
            'countGradeB',
            'countGradeC',
            'countGradeD',
            'countUnscanned'
        ));
    }

    /**
     * Display detailed score card and audit history for a single server.
     */
    public function show(Server $server)
    {
        $server->load(['latestScan', 'recommendations' => function ($q) {
            $q->where('is_resolved', false)->orderBy('severity');
        }, 'scans' => function ($q) {
            $q->latest('scanned_at')->take(10);
        }]);

        $audit = $this->scoringService->auditScan($server->latestScan);

        // Oldest → newest for the trend chart.
        $trend = $server->scans()
            ->reorder()
            ->latest('scanned_at')
            ->take(30)
            ->get(['id', 'scanned_at', 'performance_score', 'security_score'])
            ->reverse()
            ->values();

        $trendPoints = $trend->map(fn ($scan): array => [
            'at' => $scan->scanned_at->toIso8601String(),
            'performance' => $scan->performance_score,
            'security' => $scan->security_score,
        ])->all();

        return view('scoring.show', compact('server', 'audit', 'trend', 'trendPoints'));
    }
}
