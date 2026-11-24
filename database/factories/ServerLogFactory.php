<?php

namespace Database\Factories;

use App\Models\Server;
use App\Models\ServerLog;
use Illuminate\Database\Eloquent\Factories\Factory;

/**
 * @extends Factory<ServerLog>
 */
class ServerLogFactory extends Factory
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
            'log_type' => 'nginx_error',
            'file_path' => '/var/log/nginx/error.log',
        ];
    }
}
