{{ $title }}

@foreach($lines as $line)
- {{ $line }}
@endforeach
@if($url)

Details: {{ $url }}
@endif

--
Sent by {{ config('app.name') }}. Configure recipients with ALERT_MAIL_TO in .env.
