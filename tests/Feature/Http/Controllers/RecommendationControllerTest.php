<?php

namespace Tests\Feature\Http\Controllers;

use App\Models\AuditLog;
use App\Models\RecommendationEvent;
use App\Models\Server;
use App\Models\ServerRecommendation;
use App\Models\User;
use Illuminate\Foundation\Testing\LazilyRefreshDatabase;
use Tests\TestCase;

class RecommendationControllerTest extends TestCase
{
    use LazilyRefreshDatabase;

    public function test_fixing_and_reopening_are_recorded_in_the_history(): void
    {
        $operator = User::factory()->role('operator')->create(['name' => 'Budi Operator']);
        $recommendation = ServerRecommendation::factory()->create(['title' => 'Install & Enable Fail2ban', 'severity' => 'warning']);

        $this->actingAs($operator)->patch(route('recommendations.status', $recommendation), ['status' => 'fixed'])->assertRedirect();
        $this->assertSame(ServerRecommendation::Fixed, $recommendation->fresh()->status);
        $this->actingAs($operator)->patch(route('recommendations.status', $recommendation), ['status' => 'open'])->assertRedirect();
        $this->assertSame(ServerRecommendation::Open, $recommendation->fresh()->status);

        $events = RecommendationEvent::where('server_id', $recommendation->server_id)->orderBy('id')->get();
        $this->assertSame([RecommendationEvent::Resolved, RecommendationEvent::Reopened], $events->pluck('event')->all());
        $this->assertSame('Budi Operator', $events->first()->user_name);
        $this->assertSame('Install & Enable Fail2ban', $events->first()->title);
        $this->assertSame('warning', $events->first()->severity);
        $this->assertSame(1, AuditLog::where('action', 'recommendation.resolved')->count());
    }

    public function test_accepting_an_exception_stores_the_reason_and_review_date(): void
    {
        $operator = User::factory()->role('operator')->create();
        $recommendation = ServerRecommendation::factory()->create(['title' => 'Upgrade PHP 7.4 (End of Life)']);
        $reviewAt = now()->addMonths(3)->toDateString();

        $this->actingAs($operator)->patch(route('recommendations.status', $recommendation), [
            'status' => 'accepted', 'exception_reason' => '  SIMGOS does not run on PHP 8 yet. ', 'review_at' => $reviewAt,
        ])->assertRedirect()->assertSessionHasNoErrors();

        $recommendation->refresh();
        $this->assertSame(ServerRecommendation::Accepted, $recommendation->status);
        $this->assertSame('SIMGOS does not run on PHP 8 yet.', $recommendation->exception_reason);
        $this->assertSame($reviewAt, $recommendation->review_at->toDateString());
        $event = RecommendationEvent::where('server_id', $recommendation->server_id)->sole();
        $this->assertSame(RecommendationEvent::Accepted, $event->event);
        $this->assertSame('SIMGOS does not run on PHP 8 yet.', $event->note);
        $this->assertSame('SIMGOS does not run on PHP 8 yet.', AuditLog::where('action', 'recommendation.accepted')->sole()->metadata['reason']);
    }

    public function test_an_exception_needs_a_reason_and_a_future_review_date(): void
    {
        $operator = User::factory()->role('operator')->create();
        $recommendation = ServerRecommendation::factory()->create();

        $this->actingAs($operator)->patch(route('recommendations.status', $recommendation), ['status' => 'accepted', 'exception_reason' => ''])
            ->assertSessionHasErrors('exception_reason');
        $this->actingAs($operator)->patch(route('recommendations.status', $recommendation), [
            'status' => 'accepted', 'exception_reason' => 'Legacy app', 'review_at' => now()->toDateString(),
        ])->assertSessionHasErrors('review_at');
        $this->actingAs($operator)->patch(route('recommendations.status', $recommendation), ['status' => 'ignored'])
            ->assertSessionHasErrors('status');

        $this->assertSame(ServerRecommendation::Open, $recommendation->fresh()->status);
        $this->assertSame(0, RecommendationEvent::count());
    }

    public function test_reopening_an_exception_clears_its_reason(): void
    {
        $operator = User::factory()->role('operator')->create();
        $recommendation = ServerRecommendation::factory()->accepted('Legacy app', now()->addMonth()->toDateString())->create();

        $this->actingAs($operator)->patch(route('recommendations.status', $recommendation), ['status' => 'open'])->assertRedirect();

        $recommendation->refresh();
        $this->assertSame(ServerRecommendation::Open, $recommendation->status);
        $this->assertNull($recommendation->exception_reason);
        $this->assertNull($recommendation->review_at);
    }

    public function test_viewers_cannot_change_the_status(): void
    {
        $recommendation = ServerRecommendation::factory()->create();

        $this->actingAs(User::factory()->role('viewer')->create())
            ->patch(route('recommendations.status', $recommendation), ['status' => 'fixed'])
            ->assertForbidden();
        $this->assertSame(ServerRecommendation::Open, $recommendation->fresh()->status);
    }

    public function test_index_filters_by_status_and_keeps_old_filter_links_working(): void
    {
        $viewer = User::factory()->role('viewer')->create();
        ServerRecommendation::factory()->create(['title' => 'Open Item']);
        ServerRecommendation::factory()->fixed()->create(['title' => 'Fixed Item']);
        ServerRecommendation::factory()->accepted()->create(['title' => 'Accepted Item']);

        $this->actingAs($viewer)->get(route('recommendations.index'))
            ->assertOk()->assertSee('Open Item')->assertDontSee('Fixed Item')->assertDontSee('Accepted Item');
        $this->actingAs($viewer)->get(route('recommendations.index', ['status' => 'accepted']))
            ->assertOk()->assertSee('Accepted Item')->assertDontSee('Open Item');
        $this->actingAs($viewer)->get(route('recommendations.index', ['status' => 'resolved']))
            ->assertOk()->assertSee('Fixed Item')->assertDontSee('Open Item');
        $this->actingAs($viewer)->get(route('recommendations.index', ['status' => 'all']))
            ->assertOk()->assertSee('Open Item')->assertSee('Fixed Item')->assertSee('Accepted Item');
    }

    public function test_index_shows_the_source_of_each_recommendation(): void
    {
        $viewer = User::factory()->role('viewer')->create();
        ServerRecommendation::factory()->create(['reference_title' => 'Nginx docs: server_tokens', 'reference_url' => 'https://nginx.org/en/docs/http/ngx_http_core_module.html#server_tokens']);
        ServerRecommendation::factory()->create(['reference_title' => 'Internal rule (no external standard): disk above 80%', 'reference_url' => null]);
        ServerRecommendation::factory()->create(['reference_title' => 'Bad link', 'reference_url' => 'javascript:alert(1)']);

        $this->actingAs($viewer)->get(route('recommendations.index'))
            ->assertOk()
            ->assertSee('href="https://nginx.org/en/docs/http/ngx_http_core_module.html#server_tokens"', false)
            ->assertSee('Internal rule (no external standard): disk above 80%')
            ->assertSee('Bad link')
            ->assertDontSee('javascript:alert(1)', false);
    }

    public function test_index_pagination_uses_bootstrap_markup(): void
    {
        ServerRecommendation::factory()->count(16)->create();

        $this->actingAs(User::factory()->role('viewer')->create())->get(route('recommendations.index'))
            ->assertOk()
            ->assertSee('<ul class="pagination">', false)
            ->assertDontSee('<svg class="w-5 h-5"', false);
    }

    public function test_remediation_script_leaves_out_fixed_and_accepted_findings(): void
    {
        $operator = User::factory()->role('operator')->create();
        $server = Server::factory()->create();
        ServerRecommendation::factory()->for($server)->create(['fix_command' => 'echo open-fix']);
        ServerRecommendation::factory()->for($server)->fixed()->create(['fix_command' => 'echo fixed-fix']);
        ServerRecommendation::factory()->for($server)->accepted()->create(['fix_command' => 'echo accepted-fix']);

        $script = $this->actingAs($operator)->get(route('servers.generate-script', $server))->assertOk()->getContent();

        $this->assertStringContainsString('echo open-fix', $script);
        $this->assertStringNotContainsString('echo fixed-fix', $script);
        $this->assertStringNotContainsString('echo accepted-fix', $script);
    }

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
