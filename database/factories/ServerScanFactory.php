<?php

namespace Database\Factories;

use App\Models\Server;
use App\Models\ServerScan;
use Illuminate\Database\Eloquent\Factories\Factory;

/**
 * @extends Factory<ServerScan>
 */
class ServerScanFactory extends Factory
{
    /**
     * Define the model's default state.
     *
     * @return array<string, mixed>
     */
    public function definition(): array
    {
        return [
            'server_id' => Server::factory(),
            'scanned_at' => now(),
            'performance_score' => fake()->numberBetween(40, 100),
            'security_score' => fake()->numberBetween(40, 100),
        ];
    }
}
