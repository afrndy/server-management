<?php

use App\Services\RecommendationEngineService;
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
        Schema::table('server_recommendations', function (Blueprint $table) {
            $table->string('rule_key')->nullable()->after('category');
            $table->index(['server_id', 'rule_key']);
        });

        // Backfill so existing "resolved" marks survive the next scan.
        DB::table('server_recommendations')->orderBy('id')->each(function (object $row): void {
            DB::table('server_recommendations')->where('id', $row->id)->update([
                'rule_key' => RecommendationEngineService::ruleKey($row->category, $row->title),
            ]);
        });
    }

    /**
     * Reverse the migrations.
     */
    public function down(): void
    {
        Schema::table('server_recommendations', function (Blueprint $table) {
            $table->dropIndex(['server_id', 'rule_key']);
            $table->dropColumn('rule_key');
        });
    }
};
