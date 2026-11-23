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
        Schema::create('servers', function (Blueprint $table) {
            $table->id();
            $table->string('name');
            $table->string('ip_address');
            $table->integer('ssh_port')->default(22);
            $table->string('ssh_username')->default('root');
            $table->string('auth_type')->default('password'); // 'password' or 'key'
            $table->text('ssh_password')->nullable();
            $table->text('ssh_private_key')->nullable();
            $table->text('ssh_key_passphrase')->nullable();
            $table->string('status')->default('pending'); // online, offline, error, pending
            $table->timestamp('last_scanned_at')->nullable();
            $table->text('last_error')->nullable();
            $table->string('os_info')->nullable();
            $table->integer('cpu_cores')->nullable();
            $table->integer('ram_total_mb')->nullable();
            $table->integer('ram_used_mb')->nullable();
            $table->float('disk_total_gb')->nullable();
            $table->float('disk_used_gb')->nullable();
            $table->string('load_average')->nullable();
            $table->string('uptime')->nullable();
            $table->string('web_server_type')->nullable(); // nginx, apache, both, none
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
        Schema::dropIfExists('servers');
    }
};
