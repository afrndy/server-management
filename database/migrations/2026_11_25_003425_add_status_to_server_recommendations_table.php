<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

/**
 * Replaces the single "resolved" flag with three states: open, fixed (someone changed the server)
 * and accepted (a deliberate exception, with a reason and an optional review date).
 * Rows marked resolved become "fixed", so the next scan reopens the ones that are still detected.
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::table('server_recommendations', function (Blueprint $table) {
            $table->string('status', 20)->default('open')->after('fix_command')->index();
            $table->text('exception_reason')->nullable()->after('status');
            $table->date('review_at')->nullable()->after('exception_reason');
        });

        DB::table('server_recommendations')->where('is_resolved', true)->update(['status' => 'fixed']);

        Schema::table('server_recommendations', function (Blueprint $table) {
            $table->dropColumn('is_resolved');
        });
    }

    public function down(): void
    {
        Schema::table('server_recommendations', function (Blueprint $table) {
            $table->boolean('is_resolved')->default(false)->after('fix_command');
        });

        DB::table('server_recommendations')->where('status', '!=', 'open')->update(['is_resolved' => true]);

        Schema::table('server_recommendations', function (Blueprint $table) {
            $table->dropIndex(['status']);
            $table->dropColumn(['status', 'exception_reason', 'review_at']);
        });
    }
};
