<?php

namespace Database\Factories;

use App\Models\RecommendationEvent;
use App\Models\Server;
use Illuminate\Database\Eloquent\Factories\Factory;

/**
 * @extends Factory<RecommendationEvent>
 */
class RecommendationEventFactory extends Factory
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
            'user_id' => null,
            'user_name' => null,
            'event' => RecommendationEvent::NoLongerDetected,
            'rule_key' => 'security:'.str($title)->slug(),
            'category' => 'security',
            'severity' => 'warning',
            'title' => $title,
        ];
    }

    public function resolvedBy(string $userName): static
    {
        return $this->state(fn (): array => ['event' => RecommendationEvent::Resolved, 'user_name' => $userName]);
    }
}
