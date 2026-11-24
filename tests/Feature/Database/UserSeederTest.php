<?php

namespace Tests\Feature\Database;

use App\Models\User;
use Database\Seeders\UserSeeder;
use Illuminate\Foundation\Testing\LazilyRefreshDatabase;
use Illuminate\Support\Facades\Hash;
use PHPUnit\Framework\Attributes\DataProvider;
use RuntimeException;
use Tests\TestCase;

class UserSeederTest extends TestCase
{
    use LazilyRefreshDatabase;

    /**
     * @return array<string, array{?string}>
     */
    public static function unusablePasswords(): array
    {
        return [
            'not set' => [null],
            'the old default' => ['admin'],
            'letters only' => ['onlyletterslong'],
        ];
    }

    #[DataProvider('unusablePasswords')]
    public function test_seeder_refuses_to_create_admins_without_a_strong_password(?string $password): void
    {
        config(['app.admin_seed_password' => $password]);

        try {
            $this->seed(UserSeeder::class);
            $this->fail('The seeder ran without a usable ADMIN_SEED_PASSWORD.');
        } catch (RuntimeException $e) {
            $this->assertStringContainsString('ADMIN_SEED_PASSWORD', $e->getMessage());
        }

        $this->assertDatabaseCount('users', 0);
    }

    public function test_seeder_creates_admins_with_the_configured_password(): void
    {
        config(['app.admin_seed_password' => 'Seeded-pass-2026']);

        $this->seed(UserSeeder::class);

        $admin = User::where('email', 'admin@admin.com')->sole();
        $this->assertTrue($admin->isAdmin());
        $this->assertTrue(Hash::check('Seeded-pass-2026', $admin->password));
    }
}
