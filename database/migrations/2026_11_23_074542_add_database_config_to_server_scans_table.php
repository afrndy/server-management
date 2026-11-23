<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    /**
     * Run the migrations.
     */
    public function up(): void
    {
        Schema::table('server_scans', function (Blueprint $table) {
            $table->json('database_config')->nullable()->after('php_config');
        });
    }

    /**
     * Reverse the migrations.
     */
    public function down(): void
    {
        Schema::table('server_scans', function (Blueprint $table) {
            $table->dropColumn('database_config');
        });
    }
};
