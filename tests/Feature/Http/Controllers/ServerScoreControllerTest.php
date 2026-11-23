<?php

namespace Tests\Feature\Http\Controllers;

use App\Models\Server;
use App\Models\ServerScan;
use App\Models\User;
use Illuminate\Foundation\Testing\LazilyRefreshDatabase;
use Tests\TestCase;

class ServerScoreControllerTest extends TestCase
{
    use LazilyRefreshDatabase;

    protected function scan(Server $server, int $daysAgo, int $performance, int $security): void
    {
        ServerScan::create([
            'server_id' => $server->id,
            'scanned_at' => now()->subDays($daysAgo),
            'performance_score' => $performance,
            'security_score' => $security,
        ]);
    }

    public function test_score_trend_lists_scans_oldest_first(): void
    {
        $viewer = User::factory()->role('viewer')->create();
        $server = Server::factory()->create(['last_scanned_at' => now()]);
        $this->scan($server, 1, 81, 64);
        $this->scan($server, 3, 70, 55);

        $response = $this->actingAs($viewer)->get(route('scoring.show', $server));

        $response->assertOk()->assertSee('Score Trend');
        $this->assertSame([70, 81], $response->viewData('trend')->pluck('performance_score')->all());
    }

    public function test_score_trend_is_hidden_with_a_single_scan(): void
    {
        $viewer = User::factory()->role('viewer')->create();
        $server = Server::factory()->create(['last_scanned_at' => now()]);
        $this->scan($server, 0, 90, 90);

        $this->actingAs($viewer)->get(route('scoring.show', $server))
            ->assertOk()
            ->assertDontSee('scoreTrendChart');
    }
}
