{{-- The guideline a recommendation is based on. Expects $rec (ServerRecommendation). --}}
@if($rec->reference_title)
    <p class="text-muted fs-12 mb-3">
        <i class="ri-book-open-line me-1"></i> <strong>Source:</strong>
        @if(str_starts_with((string) $rec->reference_url, 'https://'))
            <a href="{{ $rec->reference_url }}" target="_blank" rel="noopener noreferrer">{{ $rec->reference_title }} <i class="ri-external-link-line"></i></a>
        @else
            {{ $rec->reference_title }}
        @endif
    </p>
@endif
