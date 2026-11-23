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
        Schema::create('server_recommendations', function (Blueprint $table) {
            $table->id();
            $table->foreignId('server_id')->constrained('servers')->cascadeOnDelete();
            $table->string('category'); // performance, nginx, apache, php, security, log_issue, resource
            $table->string('severity'); // critical, warning, info
            $table->string('title');
            $table->text('description');
            $table->string('current_value')->nullable();
            $table->string('recommended_value')->nullable();
            $table->text('impact')->nullable();
            $table->text('fix_command')->nullable();
            $table->boolean('is_resolved')->default(false);
            $table->timestamps();
        });
    }

    /**
     * Reverse the migrations.
     */
    public function down(): void
    {
        Schema::dropIfExists('server_recommendations');
    }
};
