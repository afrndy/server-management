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
        Schema::table('servers', function (Blueprint $table) {
            $table->string('scan_trigger')->nullable()->after('scan_step'); // manual, scheduled, initial
            $table->string('scan_requested_by')->nullable()->after('scan_trigger'); // user name snapshot
        });
    }

    /**
     * Reverse the migrations.
     */
    public function down(): void
    {
        Schema::table('servers', function (Blueprint $table) {
            $table->dropColumn(['scan_trigger', 'scan_requested_by']);
        });
    }
};
