<?php

namespace App\Http\Requests;

use App\Http\Requests\Concerns\ServerConnectionRules;
use Illuminate\Contracts\Validation\ValidationRule;
use Illuminate\Foundation\Http\FormRequest;

class TestServerConnectionRequest extends FormRequest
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
            'ip_address' => $this->hostRules(),
            'ssh_port' => 'required|integer|min:1|max:65535',
            'ssh_username' => $this->sshUsernameRules(),
            'auth_type' => 'required|in:password,key',
            'ssh_password' => 'nullable|string',
            'ssh_private_key' => 'nullable|string',
            'ssh_key_passphrase' => 'nullable|string',
            ...$this->privilegeRules(),
            'privilege_password' => 'nullable|string',
            'server_id' => 'nullable|integer|exists:servers,id',
        ];
    }
}
