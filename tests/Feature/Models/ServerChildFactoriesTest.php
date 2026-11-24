<?php

namespace Tests\Feature\Models;

use App\Models\ServerLog;
use App\Models\ServerRecommendation;
use App\Models\ServerScan;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Tests\TestCase;

class ServerChildFactoriesTest extends TestCase
{
    use RefreshDatabase;

    public function test_scan_factory_persists_a_scan_belonging_to_a_server(): void
    {
        $scan = ServerScan::factory()->create();

        $this->assertModelExists($scan->server);
        $this->assertTrue($scan->scanned_at->isToday());
        $this->assertIsInt($scan->security_score);
    }

    public function test_log_factory_persists_a_log_belonging_to_a_server(): void
    {
        $log = ServerLog::factory()->create();

        $this->assertModelExists($log->server);
        $this->assertSame('nginx_error', $log->log_type);
    }

    public function test_recommendation_factory_is_unresolved_unless_the_resolved_state_is_used(): void
    {
        $open = ServerRecommendation::factory()->create();
        $resolved = ServerRecommendation::factory()->resolved()->create();

        $this->assertModelExists($open->server);
        $this->assertFalse($open->fresh()->is_resolved);
        $this->assertTrue($resolved->fresh()->is_resolved);
    }
}
