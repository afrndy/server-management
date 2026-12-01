@extends('layouts.app')

@section('title', 'Account Security')

@section('content')
<div class="container-fluid p-0">
    <div class="page-title-box">
        <div>
            <h4 class="mb-1 text-dark fw-bold">Account Security</h4>
            <p class="text-muted mb-0">Protect your sign-in with a second factor from an authenticator app.</p>
        </div>
    </div>

    <div class="row justify-content-center">
        <div class="col-lg-8">
            @if($recoveryCodes)
                <div class="card shadow-sm border border-warning mb-4">
                    <div class="card-body">
                        <h6 class="fw-bold text-dark"><i class="ri-key-2-line text-warning me-1"></i> Save your recovery codes now</h6>
                        <p class="fs-13 text-muted mb-3">Each code works once if you lose your phone. They are shown only this time; store them in a password manager.</p>
                        <div class="row g-2 font-monospace fs-14 mb-3" id="recoveryCodeList">
                            @foreach($recoveryCodes as $code)
                                <div class="col-6 col-md-3"><span class="d-block bg-light border rounded px-2 py-1 text-center">{{ $code }}</span></div>
                            @endforeach
                        </div>
                        <button type="button" class="btn btn-sm btn-light border" onclick="navigator.clipboard.writeText(@js(implode("\n", $recoveryCodes))); this.textContent = 'Copied';">
                            <i class="ri-file-copy-line me-1"></i> Copy codes
                        </button>
                    </div>
                </div>
            @endif

            <div class="card shadow-sm border">
                <div class="card-header bg-white d-flex justify-content-between align-items-center">
                    <h5 class="card-title text-dark mb-0">
                        <i class="ri-shield-keyhole-line text-primary me-1"></i> Two-Factor Authentication
                    </h5>
                    @if($user->hasTwoFactorEnabled())
                        <span class="badge badge-soft-success"><i class="ri-checkbox-circle-line me-1"></i> Enabled</span>
                    @else
                        <span class="badge bg-light text-muted border">Disabled</span>
                    @endif
                </div>
                <div class="card-body p-4">
                    @if($user->hasTwoFactorEnabled())
                        <p class="fs-13 text-muted">
                            Enabled {{ $user->two_factor_confirmed_at->diffForHumans() }}.
                            {{ count($user->two_factor_recovery_codes ?? []) }} recovery code(s) left.
                        </p>

                        <div class="row g-3">
                            <div class="col-md-6">
                                <form action="{{ route('account.two-factor.recovery-codes') }}" method="POST" class="border rounded p-3 h-100">
                                    @csrf
                                    <h6 class="fw-semibold fs-13">New recovery codes</h6>
                                    <p class="fs-12 text-muted">Invalidates the old codes.</p>
                                    <input type="password" name="password" class="form-control form-control-sm mb-2 @error('password') is-invalid @enderror" placeholder="Current password" required autocomplete="current-password">
                                    <button type="submit" class="btn btn-sm btn-light border">Regenerate codes</button>
                                </form>
                            </div>
                            <div class="col-md-6">
                                <form action="{{ route('account.two-factor.disable') }}" method="POST" class="border border-danger-subtle rounded p-3 h-100">
                                    @csrf
                                    @method('DELETE')
                                    <h6 class="fw-semibold fs-13 text-danger">Disable 2FA</h6>
                                    <p class="fs-12 text-muted">Your account will be protected by the password only.</p>
                                    <input type="password" name="password" class="form-control form-control-sm mb-2" placeholder="Current password" required autocomplete="current-password">
                                    <input type="text" name="code" class="form-control form-control-sm font-monospace mb-2 @error('code') is-invalid @enderror" placeholder="Authentication or recovery code" required autocomplete="one-time-code" maxlength="20">
                                    <button type="submit" class="btn btn-sm btn-outline-danger">Disable</button>
                                </form>
                            </div>
                        </div>
                        @error('password')
                            <div class="text-danger fs-12 mt-2">{{ $message }}</div>
                        @enderror
                        @error('code')
                            <div class="text-danger fs-12 mt-2">{{ $message }}</div>
                        @enderror

                    @elseif($pendingSecret)
                        <ol class="fs-13 ps-3">
                            <li class="mb-2">Install an authenticator app (Google Authenticator, Microsoft Authenticator, Authy, 1Password…).</li>
                            <li class="mb-2">Scan this QR code, or type the key manually.</li>
                        </ol>

                        <div class="d-flex flex-wrap align-items-center gap-4 mb-4">
                            <div id="twoFactorQr" class="border rounded p-2 bg-white" style="width: 196px; height: 196px;" aria-label="QR code for authenticator app"></div>
                            <div>
                                <div class="fs-12 text-muted mb-1">Setup key</div>
                                <code class="fs-14 user-select-all">{{ trim(chunk_split($pendingSecret, 4, ' ')) }}</code>
                            </div>
                        </div>

                        <form action="{{ route('account.two-factor.confirm') }}" method="POST" class="d-flex flex-wrap align-items-start gap-2" style="max-width: 420px;">
                            @csrf
                            <div class="flex-grow-1">
                                <label class="form-label fs-13 fw-semibold">3. Enter the 6-digit code from the app</label>
                                <input type="text" name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="7"
                                       class="form-control font-monospace @error('code') is-invalid @enderror" placeholder="000000" required autofocus>
                                @error('code')
                                    <div class="invalid-feedback">{{ $message }}</div>
                                @enderror
                            </div>
                            <button type="submit" class="btn btn-primary" style="margin-top: 1.9rem;">Confirm &amp; enable</button>
                        </form>

                    @else
                        <p class="fs-13 text-muted">
                            With two-factor authentication, signing in also needs a 6-digit code from your phone.
                            Strongly recommended for admins and operators: this account can reach root on your servers.
                        </p>
                        <form action="{{ route('account.two-factor.enable') }}" method="POST">
                            @csrf
                            <button type="submit" class="btn btn-primary"><i class="ri-shield-check-line me-1"></i> Set up two-factor authentication</button>
                        </form>
                    @endif
                </div>
            </div>
        </div>
    </div>
</div>
@endsection

@if($otpauthUrl)
@push('scripts')
{{-- QR is drawn in the browser; the secret is not sent anywhere. --}}
<script src="https://cdn.jsdelivr.net/npm/qrcode-generator@1.4.4/qrcode.js" integrity="sha384-8FWZA6BGMXhsfO+BLtrJK0We6gg5o1JyO8xQm6peWDEUs17ACA5ziE/NIAkl9z2k" crossorigin="anonymous"></script>
<script>
    document.addEventListener('DOMContentLoaded', function () {
        const qr = qrcode(0, 'M');
        qr.addData(@js($otpauthUrl));
        qr.make();
        document.getElementById('twoFactorQr').innerHTML = qr.createSvgTag({cellSize: 4, margin: 2, scalable: true});
    });
</script>
@endpush
@endif
