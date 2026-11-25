<?php

namespace App\Http\Controllers;

use App\Http\Requests\UpdateRecommendationStatusRequest;
use App\Models\RecommendationEvent;
use App\Models\Server;
use App\Models\ServerRecommendation;
use App\Services\AuditLogger;
use Illuminate\Http\RedirectResponse;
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

        // "unresolved" and "resolved" are the filter values of older bookmarks.
        $status = match ($request->input('status', ServerRecommendation::Open)) {
            'unresolved' => ServerRecommendation::Open,
            'resolved' => ServerRecommendation::Fixed,
            default => $request->input('status', ServerRecommendation::Open),
        };

        if (in_array($status, ServerRecommendation::Statuses, true)) {
            $query->where('status', $status);
        }

        $recommendations = $query->orderByRaw("CASE WHEN severity = 'critical' THEN 1 WHEN severity = 'warning' THEN 2 ELSE 3 END")
            ->latest()
            ->paginate(15);

        return view('recommendations.index', compact('recommendations'));
    }

    /**
     * Mark a finding fixed, accept it as an exception (with a reason) or reopen it.
     */
    public function updateStatus(UpdateRecommendationStatusRequest $request, ServerRecommendation $recommendation): RedirectResponse
    {
        $status = $request->validated('status');
        $isAccepted = $status === ServerRecommendation::Accepted;
        $reason = $isAccepted ? trim((string) $request->validated('exception_reason')) : null;

        $recommendation->update([
            'status' => $status,
            'exception_reason' => $reason,
            'review_at' => $isAccepted ? $request->validated('review_at') : null,
        ]);

        [$event, $action, $label] = match ($status) {
            ServerRecommendation::Fixed => [RecommendationEvent::Resolved, 'recommendation.resolved', 'Marked fixed'],
            ServerRecommendation::Accepted => [RecommendationEvent::Accepted, 'recommendation.accepted', 'Accepted as exception'],
            default => [RecommendationEvent::Reopened, 'recommendation.reopened', 'Reopened'],
        };

        RecommendationEvent::record($recommendation, $event, $request->user(), $reason);

        $this->audit->log(
            $action,
            "{$label}: {$recommendation->title}",
            $recommendation->server,
            array_filter([
                'recommendation_id' => $recommendation->id,
                'rule_key' => $recommendation->rule_key,
                'reason' => $reason,
                'review_at' => $recommendation->review_at?->toDateString(),
            ])
        );

        return back()->with('success', "{$label}: {$recommendation->title}");
    }

    /**
     * Download consolidated bash fix script for a server
     */
    public function generateScript(Server $server)
    {
        $recs = $server->recommendations()->open()->whereNotNull('fix_command')->get();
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
