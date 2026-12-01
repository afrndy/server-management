<?php

namespace App\Http\Requests;

use Illuminate\Contracts\Validation\ValidationRule;
use Illuminate\Foundation\Http\FormRequest;
use Illuminate\Validation\Rule;
use Illuminate\Validation\Rules\Password;

class UpdateUserRequest extends FormRequest
{
    /**
     * Access is checked by the can:manage-users middleware on the route.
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
            // No control characters or markup: names are shown in pages, confirm dialogs and alerts.
            'name' => ['required', 'string', 'max:255', 'not_regex:/[\x00-\x1F\x7F<>]/'],
            'email' => ['required', 'string', 'max:255', Rule::unique('users', 'email')->ignore($this->route('user'))],
            'role' => 'required|in:admin,operator,viewer',
            'status' => 'required|in:active,inactive',
            'password' => ['nullable', 'string', 'confirmed', Password::defaults()],
        ];
    }
}
