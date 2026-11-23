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
            $table->string('privilege_mode')->default('auto')->after('ssh_key_passphrase'); // auto, sudo, su
            $table->boolean('sudo_use_ssh_password')->default(true)->after('privilege_mode');
            $table->text('privilege_password')->nullable()->after('sudo_use_ssh_password'); // sudo or root password (encrypted)
        });
    }

    /**
     * Reverse the migrations.
     */
    public function down(): void
    {
        Schema::table('servers', function (Blueprint $table) {
            $table->dropColumn(['privilege_mode', 'sudo_use_ssh_password', 'privilege_password']);
        });
    }
};
