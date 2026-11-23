<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Sign In - Velzon Server Management &amp; Optimizer</title>
    
    <!-- Google Fonts -->
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Poppins:wght@300;400;500;600;700&display=swap" rel="stylesheet">
    
    <!-- Bootstrap 5 CSS -->
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
    
    <!-- RemixIcon -->
    <link href="https://cdn.jsdelivr.net/npm/remixicon@4.2.0/fonts/remixicon.css" rel="stylesheet">

    <style>
        :root {
            --vz-primary: #405189;
            --vz-success: #0ab39c;
            --vz-body-bg: #f3f3f9;
        }

        body {
            font-family: 'Poppins', -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
            background-color: var(--vz-body-bg);
            min-height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
            padding: 1.5rem;
            position: relative;
            overflow-x: hidden;
        }

        /* Velzon Header Wave Background */
        .auth-bg-cover {
            position: fixed;
            top: 0;
            left: 0;
            right: 0;
            height: 380px;
            background: linear-gradient(135deg, #181b24 0%, #202738 50%, #405189 100%);
            z-index: 1;
        }

        .auth-page-content {
            position: relative;
            z-index: 2;
            width: 100%;
            max-width: 460px;
        }

        .card {
            border: 1px solid #e9ebec;
            border-radius: 0.6rem;
            box-shadow: 0 10px 25px rgba(56, 65, 74, 0.12);
            background-color: #ffffff;
        }

        .brand-logo-icon {
            width: 44px;
            height: 44px;
            background: linear-gradient(135deg, #405189, #0ab39c);
            border-radius: 10px;
            display: inline-flex;
            align-items: center;
            justify-content: center;
            color: #fff;
            font-size: 1.5rem;
            box-shadow: 0 4px 10px rgba(10, 179, 156, 0.35);
        }

        .form-control {
            padding: 0.65rem 0.9rem;
            font-size: 0.875rem;
            border-color: #ced4da;
            border-radius: 0.35rem;
        }

        .form-control:focus {
            border-color: #405189;
            box-shadow: 0 0 0 0.15rem rgba(64, 81, 137, 0.2);
        }

        .btn-primary {
            background-color: #405189;
            border-color: #405189;
            padding: 0.65rem 1.25rem;
            font-weight: 500;
            font-size: 0.9rem;
            border-radius: 0.35rem;
            transition: all 0.2s ease;
        }

        .btn-primary:hover {
            background-color: #364474;
            border-color: #364474;
        }

        .credential-pill {
            background-color: #f0f4f9;
            border: 1px dashed #b8c7db;
            border-radius: 6px;
            padding: 0.65rem 0.85rem;
            cursor: pointer;
            transition: background 0.2s;
        }
        .credential-pill:hover {
            background-color: #e5edf7;
        }
    </style>
</head>
<body>
    <div class="auth-bg-cover"></div>

    <div class="auth-page-content">
        <!-- Logo & Title Header -->
        <div class="text-center mb-4 text-white">
            <div class="brand-logo-icon mb-2">
                <i class="ri-pulse-fill"></i>
            </div>
            <h3 class="fw-bold text-white mb-1" style="letter-spacing: 0.5px;">VELZON <span class="badge bg-success fs-12 px-2 py-1 align-middle">OPS</span></h3>
            <p class="text-white-50 fs-13 mb-0">Server Infrastructure &amp; Speed Optimizer</p>
        </div>

        <!-- Login Card -->
        <div class="card">
            <div class="card-body p-4 p-sm-5">
                <div class="text-center mb-4">
                    <h5 class="text-primary fw-bold mb-1">Welcome Back !</h5>
                    <p class="text-muted fs-13">Sign in to continue to your server dashboard.</p>
                </div>

                @if(session('success'))
                    <div class="alert alert-success alert-dismissible fade show fs-12 py-2" role="alert">
                        <i class="ri-checkbox-circle-fill me-1"></i> {{ session('success') }}
                        <button type="button" class="btn-close" data-bs-dismiss="alert"></button>
                    </div>
                @endif

                @if($errors->any())
                    <div class="alert alert-danger alert-dismissible fade show fs-12 py-2" role="alert">
                        <i class="ri-error-warning-fill me-1"></i> {{ $errors->first() }}
                        <button type="button" class="btn-close" data-bs-dismiss="alert"></button>
                    </div>
                @endif

                <form action="{{ route('login') }}" method="POST">
                    @csrf

                    <!-- Username / Email -->
                    <div class="mb-3">
                        <label for="username" class="form-label fs-13 fw-semibold text-dark">Username or Email</label>
                        <div class="input-group">
                            <span class="input-group-text bg-light text-muted border-end-0"><i class="ri-user-line"></i></span>
                            <input type="text" class="form-control border-start-0 @error('username') is-invalid @enderror" id="username" name="username" value="{{ old('username', 'admin') }}" placeholder="Enter username or email" required autofocus>
                        </div>
                    </div>

                    <!-- Password -->
                    <div class="mb-3">
                        <label for="password" class="form-label fs-13 fw-semibold text-dark">Password</label>
                        <div class="input-group">
                            <span class="input-group-text bg-light text-muted border-end-0"><i class="ri-lock-2-line"></i></span>
                            <input type="password" class="form-control border-start-0 border-end-0 @error('password') is-invalid @enderror" id="password" name="password" value="admin" placeholder="Enter password" required>
                            <button class="btn btn-light border border-start-0 text-muted" type="button" id="togglePasswordBtn">
                                <i class="ri-eye-line" id="togglePasswordIcon"></i>
                            </button>
                        </div>
                    </div>

                    <!-- Remember me & Quick Fill -->
                    <div class="d-flex justify-content-between align-items-center mb-3 fs-13">
                        <div class="form-check">
                            <input class="form-check-input" type="checkbox" name="remember" id="remember" {{ old('remember', true) ? 'checked' : '' }}>
                            <label class="form-check-label text-muted" for="remember">
                                Remember me
                            </label>
                        </div>
                    </div>

                    <!-- Quick Autofill Helper -->
                    <div class="credential-pill mb-4" onclick="autofillAdmin()" title="Click to autofill credentials">
                        <div class="d-flex align-items-center justify-content-between">
                            <div class="fs-12 text-muted">
                                <i class="ri-key-2-line text-primary me-1"></i> Default Login:
                                <strong>User:</strong> <code>admin</code> | <strong>Pass:</strong> <code>admin</code>
                            </div>
                            <span class="badge bg-primary fs-10 px-2 py-1">Autofill</span>
                        </div>
                    </div>

                    <!-- Submit Button -->
                    <div class="mt-4">
                        <button class="btn btn-primary w-100 shadow-sm" type="submit">
                            <i class="ri-login-box-line align-middle me-1"></i> Sign In
                        </button>
                    </div>
                </form>
            </div>
        </div>

        <div class="text-center mt-3 text-muted fs-12">
            2026 &copy; Velzon Server Management &amp; Speed Optimizer.
        </div>
    </div>

    <!-- Bootstrap 5 JS -->
    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js"></script>

    <script>
        // Toggle password visibility
        const toggleBtn = document.getElementById('togglePasswordBtn');
        const passInput = document.getElementById('password');
        const icon = document.getElementById('togglePasswordIcon');

        if (toggleBtn && passInput) {
            toggleBtn.addEventListener('click', function() {
                if (passInput.type === 'password') {
                    passInput.type = 'text';
                    icon.classList.remove('ri-eye-line');
                    icon.classList.add('ri-eye-off-line');
                } else {
                    passInput.type = 'password';
                    icon.classList.remove('ri-eye-off-line');
                    icon.classList.add('ri-eye-line');
                }
            });
        }

        function autofillAdmin() {
            document.getElementById('username').value = 'admin';
            document.getElementById('password').value = 'admin';
        }
    </script>
</body>
</html>
