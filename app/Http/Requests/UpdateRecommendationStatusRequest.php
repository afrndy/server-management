<?php

namespace App\Http\Requests;

use App\Models\ServerRecommendation;
use Illuminate\Contracts\Validation\ValidationRule;
use Illuminate\Foundation\Http\FormRequest;
use Illuminate\Validation\Rule;

class UpdateRecommendationStatusRequest extends FormRequest
{
    /**
     * Access is checked by the can:manage-servers middleware on the route.
     */
    public function authorize(): bool
    {
        return true;
    }

    /**
     * An accepted exception needs a reason; the review date is optional and must lie in the future.
     *
     * @return array<string, ValidationRule|array<mixed>|string>
     */
    public function rules(): array
    {
        return [
            'status' => ['required', Rule::in(ServerRecommendation::Statuses)],
            'exception_reason' => ['nullable', 'required_if:status,'.ServerRecommendation::Accepted, 'string', 'max:1000'],
            'review_at' => ['nullable', 'date', 'after:today'],
        ];
    }

    /**
     * @return array<string, string>
     */
    public function messages(): array
    {
        return [
            'exception_reason.required_if' => 'Explain why this finding is accepted as an exception.',
            'review_at.after' => 'The review date must be in the future.',
        ];
    }
}
