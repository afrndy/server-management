<?php

namespace Tests\Feature\Models;

use App\Models\Server;
use Illuminate\Foundation\Testing\LazilyRefreshDatabase;
use Tests\TestCase;

class ServerTest extends TestCase
{
    use LazilyRefreshDatabase;

    public function test_serialized_server_never_contains_decrypted_secrets(): void
    {
        $server = Server::factory()->create([
            'ssh_password' => 'ssh-secret',
            'ssh_private_key' => 'key-secret',
            'ssh_key_passphrase' => 'passphrase-secret',
            'privilege_password' => 'root-secret',
        ]);

        $json = $server->fresh()->toJson();

        foreach (['ssh-secret', 'key-secret', 'passphrase-secret', 'root-secret'] as $secret) {
            $this->assertStringNotContainsString($secret, $json);
        }
        $this->assertArrayNotHasKey('ssh_password', $server->toArray());
    }
}
