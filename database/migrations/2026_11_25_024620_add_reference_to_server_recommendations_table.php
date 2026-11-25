<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    /**
     * The guideline a recommendation is based on: a document title and, for external standards, its link.
     * Existing rows are filled in by the next scan.
     */
    public function up(): void
    {
        Schema::table('server_recommendations', function (Blueprint $table) {
            $table->string('reference_title')->nullable()->after('fix_command');
            $table->string('reference_url', 500)->nullable()->after('reference_title');
        });
    }

    public function down(): void
    {
        Schema::table('server_recommendations', function (Blueprint $table) {
            $table->dropColumn(['reference_title', 'reference_url']);
        });
    }
};
