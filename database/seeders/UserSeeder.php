<?php

namespace Database\Seeders;

use App\Models\User;
use Illuminate\Database\Seeder;
use Illuminate\Support\Facades\Validator;
use Illuminate\Validation\Rules\Password;
use RuntimeException;

class UserSeeder extends Seeder
{
    /**
     * Create the initial administrator account (admin@admin.com).
     *
     * Existing accounts are left untouched, so re-running the seeder never
     * resets a password that was already changed. The password comes from
     * ADMIN_SEED_PASSWORD; there is no built-in default. Only one account is
     * created: a second admin sharing the same password is a second way in.
     * The admin is asked to set up 2FA on first sign-in (EnsureAdminHasTwoFactor).
     */
    public function run(): void
    {
        $password = (string) config('app.admin_seed_password');

        $validator = Validator::make(['password' => $password], ['password' => ['required', Password::defaults()]]);
        if ($validator->fails()) {
            throw new RuntimeException('Set ADMIN_SEED_PASSWORD in .env before seeding: '.$validator->errors()->first('password'));
        }

        User::firstOrCreate(
            ['email' => 'admin@admin.com'],
            [
                'name' => 'Administrator',
                'password' => $password,
                'role' => 'admin',
                'status' => 'active',
            ]
        );
    }
}
