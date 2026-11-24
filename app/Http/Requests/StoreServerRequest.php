<?php

namespace App\Http\Requests;

use App\Http\Requests\Concerns\ServerConnectionRules;
use Illuminate\Contracts\Validation\ValidationRule;
use Illuminate\Foundation\Http\FormRequest;

class StoreServerRequest extends FormRequest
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
            'ssh_password' => 'nullable|required_if:auth_type,password|string',
            'ssh_private_key' => 'nullable|required_if:auth_type,key|string',
            'ssh_key_passphrase' => 'nullable|string',
            ...$this->privilegeRules(),
            'privilege_password' => 'nullable|required_if:privilege_mode,su|string',
        ];
    }
}
