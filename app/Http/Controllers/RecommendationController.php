<?php

namespace App\Http\Controllers;

use App\Models\RecommendationEvent;
use App\Models\Server;
use App\Models\ServerRecommendation;
use App\Services\AuditLogger;
use Illuminate\Http\Request;

class RecommendationController extends Controller
{
    public function __construct(
        protected AuditLogger $audit
    ) {}

    public function index(Request $request)
    {
        $query = ServerRecommendation::with('server');

        if ($request->filled('category')) {
            $query->where('category', $request->category);
        }

        if ($request->filled('severity')) {
            $query->where('severity', $request->severity);
        }

        if ($request->filled('status')) {
            if ($request->status === 'resolved') {
                $query->where('is_resolved', true);
            } elseif ($request->status === 'unresolved') {
                $query->where('is_resolved', false);
            }
        } else {
            $query->where('is_resolved', false);
        }

        $recommendations = $query->orderByRaw("CASE WHEN severity = 'critical' THEN 1 WHEN severity = 'warning' THEN 2 ELSE 3 END")
            ->latest()
            ->paginate(15);

        return view('recommendations.index', compact('recommendations'));
    }

    public function toggleResolve(Request $request, ServerRecommendation $recommendation)
    {
        $recommendation->update([
            'is_resolved' => ! $recommendation->is_resolved,
        ]);

        RecommendationEvent::record(
            $recommendation,
            $recommendation->is_resolved ? RecommendationEvent::Resolved : RecommendationEvent::Reopened,
            $request->user()
        );

        $this->audit->log(
            'recommendation.'.($recommendation->is_resolved ? 'resolved' : 'reopened'),
            ($recommendation->is_resolved ? 'Marked resolved: ' : 'Reopened: ').$recommendation->title,
            $recommendation->server,
            ['recommendation_id' => $recommendation->id, 'rule_key' => $recommendation->rule_key]
        );

        return back()->with('success', 'Recommendation status updated successfully.');
    }

    /**
     * Download consolidated bash fix script for a server
     */
    public function generateScript(Server $server)
    {
        $recs = $server->recommendations()->where('is_resolved', false)->whereNotNull('fix_command')->get();
        $this->audit->log('server.script_downloaded', "Downloaded remediation script ({$recs->count()} fixes)", $server, [
            'recommendation_ids' => $recs->pluck('id')->all(),
        ]);

        $serverName = $this->toSingleLine($server->name);
        $serverIp = $this->toSingleLine($server->ip_address);

        $script = "#!/bin/bash\n";
        $script .= "# =====================================================================\n";
        $script .= "# Velzon Server Optimizer - Automated Remediation Script\n";
        $script .= "# Target Server: {$serverName} ({$serverIp})\n";
        $script .= '# Generated at: '.date('Y-m-d H:i:s')."\n";
        $script .= "# =====================================================================\n\n";
        $script .= "set -e\n";
        $script .= "echo '>>> Starting server performance remediation...'\n\n";

        $total = count($recs);
        foreach ($recs as $i => $rec) {
            $num = $i + 1;
            $title = $this->toSingleLine($rec->title);
            $severity = $this->toSingleLine($rec->severity);
            $script .= "# [Step {$num}] {$title} ({$severity})\n";
            $script .= 'echo '.$this->quoteForBash(">>> [{$num}/{$total}] Applying: {$title}...")."\n";
            $script .= "{$rec->fix_command}\n\n";
        }

        $script .= "echo '>>> All optimization recommendations have been applied successfully!'\n";
        $script .= "echo '>>> Please trigger a rescan from the dashboard to verify results.'\n";

        return response($script, 200, [
            'Content-Type' => 'text/x-shellscript',
            'Content-Disposition' => 'attachment; filename="optimize-server-'.$server->id.'.sh"',
        ]);
    }

    /**
     * Single-quote text for bash. escapeshellarg() is not used because it applies
     * cmd.exe quoting when the app runs on Windows, while the script always runs in bash.
     */
    protected function quoteForBash(string $text): string
    {
        return "'".str_replace("'", "'\\''", $text)."'";
    }

    /**
     * Strip control characters (including newlines) so text cannot break out of a bash comment line.
     */
    protected function toSingleLine(?string $text): string
    {
        return trim((string) preg_replace('/[\x00-\x1F\x7F]+/', ' ', (string) $text));
    }
}
