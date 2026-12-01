<?php

namespace Database\Factories;

use App\Models\Server;
use Illuminate\Database\Eloquent\Factories\Factory;

/**
 * @extends Factory<Server>
 */
class ServerFactory extends Factory
{
    /**
     * Define the model's default state.
     *
     * @return array<string, mixed>
     */
    public function definition(): array
    {
        return [
            'name' => fake()->domainWord().'-web',
            // Private LAN address: a random ipv4() can be loopback or multicast, which SshTarget refuses.
            'ip_address' => fake()->localIpv4(),
            'ssh_port' => 22,
            'ssh_username' => 'root',
            'auth_type' => 'password',
            'ssh_password' => 'secret',
            'status' => 'pending',
        ];
    }

    /**
     * Indicate that the server authenticates with a private key.
     */
    public function withKey(): static
    {
        return $this->state(fn (array $attributes) => [
            'auth_type' => 'key',
            'ssh_password' => null,
            'ssh_private_key' => 'dummy-private-key',
            'ssh_key_passphrase' => 'original-passphrase',
        ]);
    }
}
