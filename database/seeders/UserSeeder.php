<?php

namespace Database\Seeders;

use App\Models\User;
use Illuminate\Database\Seeder;

class UserSeeder extends Seeder
{
    /**
     * Create the initial administrator accounts.
     *
     * Existing accounts are left untouched, so re-running the seeder never
     * resets a password that was already changed. Set ADMIN_SEED_PASSWORD
     * in .env to avoid the insecure "admin" default on fresh installs.
     */
    public function run(): void
    {
        foreach (['admin', 'admin@admin.com'] as $email) {
            User::firstOrCreate(
                ['email' => $email],
                [
                    'name' => 'Administrator',
                    'password' => config('app.admin_seed_password'),
                    'role' => 'admin',
                    'status' => 'active',
                ]
            );
        }
    }
}
