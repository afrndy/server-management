<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * Keeps the reason given when a finding is accepted as an exception.
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::table('recommendation_events', function (Blueprint $table) {
            $table->text('note')->nullable()->after('title');
        });
    }

    public function down(): void
    {
        Schema::table('recommendation_events', function (Blueprint $table) {
            $table->dropColumn('note');
        });
    }
};
