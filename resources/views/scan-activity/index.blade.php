@extends('layouts.app')

@section('title', 'Scan Activity')

@section('content')
<div class="container-fluid p-0">
    <div class="page-title-box">
        <div>
            <h4 class="mb-1 text-dark fw-bold">Scan Activity</h4>
            <p class="text-muted mb-0">Background scans queued or running right now, the queue worker status and the outcome of recent scans.</p>
        </div>
        <span class="fs-12 text-muted" id="scanActivityUpdated">
            <span class="spinner-grow spinner-grow-sm text-success me-1" style="width: .5rem; height: .5rem;"></span> Live, refreshes every 3 seconds
        </span>
    </div>

    <div id="scanActivity">
        @include('scan-activity.partials.activity')
    </div>
</div>
@endsection

@push('scripts')
<script>
    // Refresh the activity fragment in place; skip a tick while the previous request is still running.
    (function () {
        const container = document.getElementById('scanActivity');
        const status = document.getElementById('scanActivityUpdated');
        let busy = false;

        setInterval(function () {
            if (busy || document.hidden) {
                return;
            }
            busy = true;
            fetch(@json(route('scan-activity.feed')), {headers: {'Accept': 'text/html', 'X-Requested-With': 'XMLHttpRequest'}})
                .then(function (response) {
                    if (!response.ok) {
                        throw new Error(response.status);
                    }
                    return response.text();
                })
                .then(function (html) {
                    container.innerHTML = html;
                    status.classList.remove('text-danger');
                })
                .catch(function () {
                    status.classList.add('text-danger');
                })
                .finally(function () {
                    busy = false;
                });
        }, 3000);
    })();
</script>
@endpush
