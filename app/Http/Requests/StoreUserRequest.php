<?php

namespace App\Http\Requests;

use Illuminate\Contracts\Validation\ValidationRule;
use Illuminate\Foundation\Http\FormRequest;
use Illuminate\Validation\Rules\Password;

class StoreUserRequest extends FormRequest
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
            'email' => 'required|string|max:255|unique:users,email',
            'role' => 'required|in:admin,operator,viewer',
            'status' => 'required|in:active,inactive',
            'password' => ['required', 'string', 'confirmed', Password::defaults()],
        ];
    }
}
