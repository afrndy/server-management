<?php

namespace App\Http\Requests;

use Illuminate\Contracts\Validation\ValidationRule;
use Illuminate\Foundation\Http\FormRequest;

class FilterAuditLogsRequest extends FormRequest
{
    /**
     * Access is checked by the can:view-audit-log middleware on the route.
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
            'search' => 'nullable|string|max:200',
            'action' => 'nullable|string|max:100',
            'user_id' => 'nullable|integer',
            'server_id' => 'nullable|integer',
            'from' => 'nullable|date',
            'to' => 'nullable|date',
        ];
    }
}
