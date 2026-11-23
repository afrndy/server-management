<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    /**
     * Run the migrations.
     */
    public function up(): void
    {
        Schema::create('recommendation_events', function (Blueprint $table) {
            $table->id();
            $table->foreignId('server_id')->constrained()->cascadeOnDelete();
            $table->foreignId('user_id')->nullable()->constrained()->nullOnDelete();
            $table->string('user_name')->nullable();
            $table->string('event', 20);
            $table->string('rule_key')->nullable();
            $table->string('category', 50);
            $table->string('severity', 20)->nullable();
            $table->string('title');
            $table->timestamps();
            $table->index(['server_id', 'created_at']);
        });

        // Keep the resolve/reopen actions recorded before this table existed.
        DB::table('audit_logs')
            ->whereIn('action', ['recommendation.resolved', 'recommendation.reopened'])
            ->whereNotNull('server_id')
            ->whereIn('server_id', DB::table('servers')->select('id'))
            ->orderBy('id')
            ->each(function (object $log): void {
                $metadata = json_decode((string) $log->metadata, true) ?: [];
                $ruleKey = $metadata['rule_key'] ?? null;
                $current = isset($metadata['recommendation_id'])
                    ? DB::table('server_recommendations')->where('id', $metadata['recommendation_id'])->first()
                    : null;

                DB::table('recommendation_events')->insert([
                    'server_id' => $log->server_id,
                    'user_id' => DB::table('users')->where('id', $log->user_id)->exists() ? $log->user_id : null,
                    'user_name' => $log->user_name,
                    'event' => $log->action === 'recommendation.resolved' ? 'resolved' : 'reopened',
                    'rule_key' => $ruleKey,
                    'category' => $current->category ?? ($ruleKey !== null ? strtok($ruleKey, ':') : 'general'),
                    'severity' => $current->severity ?? null,
                    'title' => mb_substr((string) preg_replace('/^(Marked resolved|Reopened): /', '', (string) $log->description), 0, 250),
                    'created_at' => $log->created_at,
                    'updated_at' => $log->created_at,
                ]);
            });
    }

    /**
     * Reverse the migrations.
     */
    public function down(): void
    {
        Schema::dropIfExists('recommendation_events');
    }
};
