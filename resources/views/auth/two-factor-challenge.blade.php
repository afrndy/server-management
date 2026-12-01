<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Two-Factor Verification - Velzon Server Management &amp; Optimizer</title>

    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Poppins:wght@300;400;500;600;700&display=swap" rel="stylesheet">
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet" integrity="sha384-QWTKZyjpPEjISv5WaRU9OFeRpok6YctnYmDr5pNlyT2bRjXh0JMhjY6hW+ALEwIH" crossorigin="anonymous">
    <link href="https://cdn.jsdelivr.net/npm/remixicon@4.2.0/fonts/remixicon.css" rel="stylesheet" integrity="sha384-6FSSi597BTd6QcnsBNoLclRKxTOyyYqkaucRjFgCNr8wHVCp0COLClSPY4Vy/bjh" crossorigin="anonymous">

    <style>
        body {
            font-family: 'Poppins', -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
            background-color: #f3f3f9;
            min-height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
            padding: 1.5rem;
        }
        .auth-bg-cover {
            position: fixed; top: 0; left: 0; right: 0; height: 380px;
            background: linear-gradient(135deg, #181b24 0%, #202738 50%, #405189 100%);
            z-index: 1;
        }
        .auth-page-content { position: relative; z-index: 2; width: 100%; max-width: 460px; }
        .card { border: 1px solid #e9ebec; border-radius: 0.6rem; box-shadow: 0 10px 25px rgba(56, 65, 74, 0.12); }
        .code-input { font-size: 1.6rem; letter-spacing: 0.5rem; text-align: center; font-family: monospace; }
        .btn-primary { background-color: #405189; border-color: #405189; }
        .btn-primary:hover { background-color: #364474; border-color: #364474; }
    </style>
</head>
<body>
    <div class="auth-bg-cover"></div>

    <div class="auth-page-content">
        <div class="card">
            <div class="card-body p-4 p-sm-5">
                <div class="text-center mb-4">
                    <i class="ri-shield-keyhole-line text-primary" style="font-size: 2.5rem;"></i>
                    <h5 class="text-primary fw-bold mb-1 mt-2">Two-Factor Verification</h5>
                    <p class="text-muted fs-13 mb-0" id="hintCode">Enter the 6-digit code from your authenticator app.</p>
                    <p class="text-muted fs-13 mb-0 d-none" id="hintRecovery">Enter one of your emergency recovery codes.</p>
                </div>

                @if($errors->any())
                    <div class="alert alert-danger fs-12 py-2" role="alert">
                        <i class="ri-error-warning-fill me-1"></i> {{ $errors->first() }}
                    </div>
                @endif

                <form action="{{ route('two-factor.challenge') }}" method="POST">
                    @csrf

                    <div class="mb-3" id="codeGroup">
                        <input type="text" name="code" class="form-control code-input" inputmode="numeric" autocomplete="one-time-code"
                               pattern="[0-9 ]*" maxlength="7" placeholder="000000" autofocus>
                    </div>

                    <div class="mb-3 d-none" id="recoveryGroup">
                        <input type="text" name="recovery_code" class="form-control text-center font-monospace" autocomplete="off" placeholder="xxxxx-xxxxx">
                    </div>

                    <button class="btn btn-primary w-100 shadow-sm" type="submit">
                        <i class="ri-login-box-line align-middle me-1"></i> Verify &amp; Sign In
                    </button>
                </form>

                <div class="text-center mt-3 fs-12">
                    <a href="#" id="toggleRecovery">Lost your phone? Use a recovery code</a>
                </div>
                <div class="text-center mt-2 fs-12">
                    <a href="{{ route('login') }}" class="text-muted">Back to sign in</a>
                </div>
            </div>
        </div>
    </div>

    <script>
        document.getElementById('toggleRecovery').addEventListener('click', function (event) {
            event.preventDefault();
            const useRecovery = document.getElementById('recoveryGroup').classList.contains('d-none');
            document.getElementById('recoveryGroup').classList.toggle('d-none', !useRecovery);
            document.getElementById('codeGroup').classList.toggle('d-none', useRecovery);
            document.getElementById('hintRecovery').classList.toggle('d-none', !useRecovery);
            document.getElementById('hintCode').classList.toggle('d-none', useRecovery);
            // Only the visible field is submitted with a value.
            document.querySelector(useRecovery ? 'input[name="code"]' : 'input[name="recovery_code"]').value = '';
            document.querySelector(useRecovery ? 'input[name="recovery_code"]' : 'input[name="code"]').focus();
            this.textContent = useRecovery ? 'Use an authenticator code instead' : 'Lost your phone? Use a recovery code';
        });
    </script>
</body>
</html>
