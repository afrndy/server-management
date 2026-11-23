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
            $table->string('privilege_method')->nullable()->after('security_score'); // root, sudo, su, none
            $table->text('privilege_error')->nullable()->after('privilege_method');
            $table->json('incomplete_checks')->nullable()->after('privilege_error'); // checks that could not be verified
        });
    }

    /**
     * Reverse the migrations.
     */
    public function down(): void
    {
        Schema::table('server_scans', function (Blueprint $table) {
            $table->dropColumn(['privilege_method', 'privilege_error', 'incomplete_checks']);
        });
    }
};
