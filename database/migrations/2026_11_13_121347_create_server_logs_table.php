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
        Schema::create('server_logs', function (Blueprint $table) {
            $table->id();
            $table->foreignId('server_id')->constrained('servers')->cascadeOnDelete();
            $table->string('log_type'); // nginx_access, nginx_error, apache_access, apache_error, auth, syslog
            $table->string('file_path');
            $table->json('summary')->nullable(); // counts of 5xx, 4xx, suspicious IPs, error counts
            $table->longText('raw_tail')->nullable();
            $table->json('parsed_issues')->nullable(); // structured detected issues
            $table->timestamps();
        });
    }

    /**
     * Reverse the migrations.
     */
    public function down(): void
    {
        Schema::dropIfExists('server_logs');
    }
};
