<?php

namespace App\Http\Requests\Concerns;

/**
 * Rules shared by the add/edit server forms and the live SSH test.
 */
trait ServerConnectionRules
{
    /**
     * @return array<string, string>
     */
    protected function privilegeRules(): array
    {
        return [
            'privilege_mode' => 'required|in:auto,sudo,su',
            'sudo_use_ssh_password' => 'nullable|boolean',
        ];
    }

    /**
     * @return array<string, string>
     */
    public function messages(): array
    {
        return [
            'privilege_password.required_if' => 'The root password is required for the su method.',        ];
    }
}
