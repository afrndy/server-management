<?php

namespace App\Http\Requests;

use App\Http\Requests\Concerns\ServerConnectionRules;
use App\Models\Server;
use Illuminate\Contracts\Validation\ValidationRule;
use Illuminate\Foundation\Http\FormRequest;
use Illuminate\Validation\Validator;

class UpdateServerRequest extends FormRequest
{
    use ServerConnectionRules;

    /**
     * Access is checked by the can:manage-servers middleware on the route.
     */
    public function authorize(): bool
    {
        return true;
    }

    /**
     * @return array<string, ValidationRule|array<mixed>|string>
     */
    public function rules(): array
    {
        return [
            'name' => ['required', 'string', 'max:255', 'not_regex:/[\x00-\x1F\x7F<>]/'],
            'ip_address' => ['required', 'string', 'max:255', 'regex:/^[A-Za-z0-9.\-:\[\]]+$/'],
            'ssh_port' => 'required|integer|min:1|max:65535',
            'ssh_username' => $this->sshUsernameRules(),
            'auth_type' => 'required|in:password,key',
            'ssh_password' => 'nullable|string',
            'ssh_private_key' => 'nullable|string',
            'ssh_key_passphrase' => 'nullable|string',
            ...$this->privilegeRules(),
            'privilege_password' => 'nullable|string',
        ];
    }

    /**
     * @return array<int, callable(Validator): void>
     */
    public function after(): array
    {
        return [
            function (Validator $validator): void {
                if ($validator->errors()->isNotEmpty()) {
                    return;
                }

                // Stored secrets must never be sent to a new host/account without being re-entered;
                // otherwise anyone who can edit a server could redirect it and capture the saved password.
                // Switching the login method counts too: the other method's stored secret is dropped on save.
                if ($this->credentialsRebound()) {
                    $missingSecret = $this->input('auth_type') === 'key' ? 'ssh_private_key' : 'ssh_password';

                    if (empty($this->input($missingSecret))) {
                        $validator->errors()->add($missingSecret, $this->targetChanged()
                            ? 'Host, port or username changed: please re-enter the SSH credentials.'
                            : 'Login method changed: please enter the credentials for the new method.');

                        return;
                    }
                }

                // Switching to su needs a root password unless one is already stored for su (on the same target)
                $editedServer = $this->editedServer();
                $hasStoredRootPassword = ! $this->targetChanged()
                    && $editedServer->privilege_mode === 'su'
                    && ! empty($editedServer->privilege_password);

                if ($this->input('privilege_mode') === 'su' && empty($this->input('privilege_password')) && ! $hasStoredRootPassword) {
                    $validator->errors()->add('privilege_password', 'The root password is required for the su method.');
                }
            },
        ];
    }

    public function targetChanged(): bool
    {
        $editedServer = $this->editedServer();

        return $this->input('ip_address') !== $editedServer->ip_address
            || (int) $this->input('ssh_port') !== (int) $editedServer->ssh_port
            || $this->input('ssh_username') !== $editedServer->ssh_username;
    }

    /**
     * The saved login secrets no longer belong to what is being submitted: another host/account,
     * or another login method. Secrets not re-entered in this request must then be discarded.
     */
    public function credentialsRebound(): bool
    {
        return $this->targetChanged() || $this->input('auth_type') !== $this->editedServer()->auth_type;
    }

    protected function editedServer(): Server
    {
        return $this->route('server');
    }
}
