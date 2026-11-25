{{-- Status badge and buttons of one recommendation. Pair with status-details below the description. --}}
@if($rec->status === \App\Models\ServerRecommendation::Fixed)
    <span class="badge badge-soft-success fs-11 me-1"><i class="ri-checkbox-circle-line"></i> Fixed, waiting for rescan</span>
@elseif($rec->isAccepted())
    <span class="badge badge-soft-secondary fs-11 me-1"><i class="ri-shield-check-line"></i> Accepted exception</span>
@endif

@can('manage-servers')
    @if($rec->isOpen())
        <form action="{{ route('recommendations.status', $rec) }}" method="POST" class="d-inline">
            @csrf
            @method('PATCH')
            <input type="hidden" name="status" value="{{ \App\Models\ServerRecommendation::Fixed }}">
            <button type="submit" class="btn btn-sm btn-outline-success" title="The server was changed. The next scan checks it again and reopens it if the issue is still there.">
                <i class="ri-checkbox-circle-line align-middle"></i> Mark Fixed
            </button>
        </form>
        <button type="button" class="btn btn-sm btn-outline-secondary" data-bs-toggle="collapse" data-bs-target="#accept-{{ $rec->id }}" aria-expanded="false" aria-controls="accept-{{ $rec->id }}">
            <i class="ri-shield-check-line align-middle"></i> Accept as Exception
        </button>
    @else
        <form action="{{ route('recommendations.status', $rec) }}" method="POST" class="d-inline">
            @csrf
            @method('PATCH')
            <input type="hidden" name="status" value="{{ \App\Models\ServerRecommendation::Open }}">
            <button type="submit" class="btn btn-sm btn-outline-secondary">
                <i class="ri-arrow-go-back-line align-middle"></i> Reopen
            </button>
        </form>
    @endif
@endcan
