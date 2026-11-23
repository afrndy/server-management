<?php

namespace App\Http\Controllers;

use App\Models\Server;
use App\Models\ServerRecommendation;
use App\Models\ServerScan;

class DashboardController extends Controller
{
    public function index()
    {
        $servers = Server::with(['latestScan'])->get();
        $totalServers = $servers->count();
        $onlineServers = $servers->where('status', 'online')->count();

        $criticalRecommendations = ServerRecommendation::where('is_resolved', false)
            ->where('severity', 'critical')
            ->with('server')
            ->latest()
            ->take(6)
            ->get();

        $totalIssues = ServerRecommendation::where('is_resolved', false)->count();
        $criticalIssuesCount = ServerRecommendation::where('is_resolved', false)
            ->where('severity', 'critical')
            ->count();

        $avgPerfScore = $totalServers > 0 ? (int) round($servers->avg('performance_score')) : 0;
        $avgSecScore = $totalServers > 0 ? (int) round($servers->avg('security_score')) : 0;

        $nginxCount = $servers->whereIn('web_server_type', ['nginx', 'both'])->count();
        $apacheCount = $servers->whereIn('web_server_type', ['apache', 'both'])->count();

        // Recent Scans
        $recentScans = ServerScan::with('server')->latest('scanned_at')->take(5)->get();

        return view('dashboard.index', compact(
            'servers',
            'totalServers',
            'onlineServers',
            'criticalRecommendations',
            'totalIssues',
            'criticalIssuesCount',
            'avgPerfScore',
            'avgSecScore',
            'nginxCount',
            'apacheCount',
            'recentScans'
        ));
    }
}
