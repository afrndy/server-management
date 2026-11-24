<?php

namespace Database\Factories;

use App\Models\Server;
use App\Models\ServerRecommendation;
use Illuminate\Database\Eloquent\Factories\Factory;

/**
 * @extends Factory<ServerRecommendation>
 */
class ServerRecommendationFactory extends Factory
{
    /**
     * Define the model's default state.
     *
     * @return array<string, mixed>
     */
    public function definition(): array
    {
        $title = fake()->sentence(4);

        return [
            'server_id' => Server::factory(),
            'category' => 'security',
            'rule_key' => 'security:'.str($title)->slug(),
            'severity' => 'warning',
            'title' => $title,
            'description' => fake()->sentence(),
            'is_resolved' => false,
        ];
    }

    public function resolved(): static
    {
        return $this->state(fn (): array => ['is_resolved' => true]);
    }
}
