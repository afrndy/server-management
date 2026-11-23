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
        Schema::create('server_scans', function (Blueprint $table) {
            $table->id();
            $table->foreignId('server_id')->constrained('servers')->cascadeOnDelete();
            $table->timestamp('scanned_at');
            $table->json('system_config')->nullable();
            $table->json('nginx_config')->nullable();
            $table->json('apache_config')->nullable();
            $table->json('php_config')->nullable();
            $table->json('ssh_config')->nullable();
            $table->json('security_config')->nullable();
            $table->json('raw_output')->nullable();
            $table->integer('performance_score')->default(100);
            $table->integer('security_score')->default(100);
            $table->timestamps();
        });
    }

    /**
     * Reverse the migrations.
     */
    public function down(): void
    {
        Schema::dropIfExists('server_scans');
    }
};
