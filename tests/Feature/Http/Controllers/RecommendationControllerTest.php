<?php

namespace Tests\Feature\Http\Controllers;

use App\Models\Server;
use App\Models\ServerRecommendation;
use App\Models\User;
use Illuminate\Foundation\Testing\LazilyRefreshDatabase;
use Tests\TestCase;

class RecommendationControllerTest extends TestCase
{
    use LazilyRefreshDatabase;

    public function test_generated_script_keeps_hostile_server_name_and_title_inert(): void
    {
        $operator = User::factory()->role('operator')->create();
        // Bypasses validation on purpose: simulates data stored before the name rule existed.
        $server = Server::factory()->create(['name' => "web\nrm -rf /"]);
        ServerRecommendation::create([
            'server_id' => $server->id,
            'category' => 'nginx',
            'severity' => 'warning',
            'title' => "It's broken\nreboot",
            'description' => 'test',
            'fix_command' => 'nginx -t',
            'is_resolved' => false,
        ]);

        $response = $this->actingAs($operator)->get(route('servers.generate-script', $server));

        $response->assertOk();
        $lines = explode("\n", $response->getContent());
        $this->assertNotContains('rm -rf /', $lines);
        $this->assertNotContains('reboot', $lines);
        $this->assertContains('# Target Server: web rm -rf / ('.$server->ip_address.')', $lines);
        $this->assertContains("echo '>>> [1/1] Applying: It'\\''s broken reboot...'", $lines);
        $this->assertContains('nginx -t', $lines);
    }
}
