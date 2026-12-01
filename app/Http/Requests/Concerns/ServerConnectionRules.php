<?php

namespace App\Http\Requests\Concerns;

use App\Rules\SshTarget;

/**
 * Rules shared by the add/edit server forms and the live SSH test.
 */
trait ServerConnectionRules
{
    /**
     * Login names only (user, first.last, svc-deploy, user@domain, machine$). The name is echoed in
     * SSH error messages, so markup and shell characters are rejected here as well as escaped on output.
     *
     * @return array<int, string>
     */
    protected function sshUsernameRules(): array
    {
        return ['required', 'string', 'max:100', 'regex:/^[A-Za-z0-9._@-]+\$?$/'];
    }

    /**
     * Host name or IP the app connects to; see SshTarget for what is refused.
     *
     * @return array<int, mixed>
     */
    protected function hostRules(): array
    {
        return ['required', 'string', 'max:255', 'regex:/^[A-Za-z0-9.\-:\[\]]+$/', new SshTarget];
    }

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
            'privilege_password.required_if' => 'The root password is required for the su method.',
            'ssh_username.regex' => 'The SSH username may only contain letters, numbers, dots, dashes, underscores and @.',
        ];
    }
}
