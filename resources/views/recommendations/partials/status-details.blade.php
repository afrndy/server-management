{{-- Exception reason of an accepted recommendation, or the form to accept an open one. --}}
@if($rec->isAccepted())
    <div class="p-2 border rounded bg-light fs-12 mb-3">
        <div class="text-muted fw-semibold mb-1"><i class="ri-shield-check-line"></i> Accepted exception: the risk remains and still counts in the score.</div>
        <div class="text-dark">{{ $rec->exception_reason }}</div>
        <div class="text-muted mt-1">
            @if($rec->review_at)
                Review on {{ $rec->review_at->format('Y-m-d') }}. A scan on or after that date reopens it.
            @else
                No review date.
            @endif
        </div>
    </div>
@elseif($rec->isOpen())
    @can('manage-servers')
        @php($showForm = (string) old('accept_for') === (string) $rec->id)
        <div class="collapse {{ $showForm ? 'show' : '' }}" id="accept-{{ $rec->id }}">
            <form action="{{ route('recommendations.status', $rec) }}" method="POST" class="p-3 border rounded bg-light mb-3">
                @csrf
                @method('PATCH')
                <input type="hidden" name="status" value="{{ \App\Models\ServerRecommendation::Accepted }}">
                <input type="hidden" name="accept_for" value="{{ $rec->id }}">
                <p class="fs-12 text-muted mb-2">Use this when the finding is left as it is on purpose, for example because the change would break an application. It stays listed as an exception and still counts in the score.</p>
                <div class="mb-2">
                    <label class="form-label fs-12 fw-semibold mb-1" for="reason-{{ $rec->id }}">Reason <span class="text-danger">*</span></label>
                    <textarea name="exception_reason" id="reason-{{ $rec->id }}" rows="2" maxlength="1000" required
                        class="form-control form-control-sm {{ $showForm && $errors->has('exception_reason') ? 'is-invalid' : '' }}"
                        placeholder="Example: the hospital application does not support PHP 8 yet.">{{ $showForm ? old('exception_reason') : '' }}</textarea>
                    @if($showForm)
                        @error('exception_reason')<div class="invalid-feedback">{{ $message }}</div>@enderror
                    @endif
                </div>
                <div class="mb-2">
                    <label class="form-label fs-12 fw-semibold mb-1" for="review-{{ $rec->id }}">Review on (optional)</label>
                    <input type="date" name="review_at" id="review-{{ $rec->id }}" min="{{ today()->addDay()->toDateString() }}"
                        value="{{ $showForm ? old('review_at') : '' }}"
                        class="form-control form-control-sm w-auto {{ $showForm && $errors->has('review_at') ? 'is-invalid' : '' }}">
                    @if($showForm)
                        @error('review_at')<div class="invalid-feedback">{{ $message }}</div>@enderror
                    @endif
                </div>
                <button type="submit" class="btn btn-sm btn-secondary">Save Exception</button>
            </form>
        </div>
    @endcan
@endif
