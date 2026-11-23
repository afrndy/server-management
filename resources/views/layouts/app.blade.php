<!DOCTYPE html>
<html lang="en" data-layout="vertical" data-topbar="light" data-sidebar="dark" data-sidebar-size="lg">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="csrf-token" content="{{ csrf_token() }}">
    <title>@yield('title', 'Dashboard Analytics') - Velzon Server Manager &amp; Performance Optimizer</title>
    
    <!-- Google Fonts -->
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Poppins:wght@300;400;500;600;700&display=swap" rel="stylesheet">
    
    <!-- Bootstrap 5 CSS -->
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
    
    <!-- Icons (RemixIcon & Bootstrap Icons) -->
    <link href="https://cdn.jsdelivr.net/npm/remixicon@4.2.0/fonts/remixicon.css" rel="stylesheet">
    <link href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css" rel="stylesheet">

    <!-- ApexCharts CSS -->
    <link href="https://cdn.jsdelivr.net/npm/apexcharts@3.49.0/dist/apexcharts.min.css" rel="stylesheet">

    <!-- Velzon Inspired Theme CSS -->
    <style>
        :root {
            --vz-body-bg: #f3f3f9;
            --vz-body-color: #495057;
            --vz-vertical-menu-bg: #1c202b;
            --vz-vertical-menu-item-color: #878a99;
            --vz-vertical-menu-item-hover-color: #ffffff;
            --vz-vertical-menu-item-active-color: #ffffff;
            --vz-topbar-bg: #ffffff;
            --vz-primary: #405189;
            --vz-primary-rgb: 64, 81, 137;
            --vz-success: #0ab39c;
            --vz-info: #299cdb;
            --vz-warning: #f7b84b;
            --vz-danger: #f06548;
            --vz-dark: #212529;
            --vz-card-border: #e9ebec;
        }

        body {
            font-family: 'Poppins', -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
            background-color: var(--vz-body-bg);
            color: var(--vz-body-color);
            overflow-x: hidden;
            font-size: 0.875rem;
        }

        /* App Wrapper */
        #layout-wrapper {
            display: flex;
            width: 100%;
            min-height: 100vh;
        }

        /* Sidebar */
        .app-menu {
            width: 250px;
            background: var(--vz-vertical-menu-bg);
            position: fixed;
            top: 0;
            bottom: 0;
            left: 0;
            z-index: 1002;
            transition: all 0.3s ease;
            box-shadow: 0 2px 4px rgba(15, 34, 58, 0.12);
            overflow-y: auto;
        }

        .navbar-brand-box {
            height: 70px;
            padding: 0 1.5rem;
            display: flex;
            align-items: center;
            justify-content: flex-start;
            background: #181b24;
            border-bottom: 1px solid rgba(255, 255, 255, 0.06);
        }

        .brand-logo {
            font-size: 1.25rem;
            font-weight: 700;
            color: #fff;
            text-decoration: none;
            display: flex;
            align-items: center;
            gap: 10px;
            letter-spacing: 0.5px;
        }

        .brand-logo-icon {
            width: 32px;
            height: 32px;
            background: linear-gradient(135deg, #405189, #0ab39c);
            border-radius: 8px;
            display: flex;
            align-items: center;
            justify-content: center;
            color: #fff;
            font-size: 1.1rem;
        }

        .sidebar-menu {
            padding: 1.25rem 0;
            list-style: none;
            margin: 0;
        }

        .menu-title {
            letter-spacing: .05em;
            cursor: default;
            font-size: 11px;
            text-transform: uppercase;
            color: #5b627b;
            font-weight: 600;
            padding: 12px 24px 6px;
        }

        .nav-link-custom {
            display: flex;
            align-items: center;
            gap: 12px;
            padding: 0.65rem 1.5rem;
            color: var(--vz-vertical-menu-item-color);
            text-decoration: none;
            font-weight: 500;
            font-size: 0.88rem;
            transition: all 0.2s ease;
            border-left: 3px solid transparent;
        }

        .nav-link-custom:hover {
            color: var(--vz-vertical-menu-item-hover-color);
            background-color: rgba(255, 255, 255, 0.05);
        }

        .nav-link-custom.active {
            color: #ffffff;
            background: rgba(64, 81, 137, 0.25);
            border-left-color: #0ab39c;
        }

        .nav-link-custom i {
            font-size: 1.15rem;
            width: 20px;
        }

        /* Main Content Container */
        .main-content {
            margin-left: 250px;
            width: calc(100% - 250px);
            min-height: 100vh;
            display: flex;
            flex-direction: column;
            transition: all 0.3s ease;
        }

        /* Topbar */
        .page-topbar {
            height: 70px;
            background: var(--vz-topbar-bg);
            border-bottom: 1px solid var(--vz-card-border);
            padding: 0 1.5rem;
            display: flex;
            align-items: center;
            justify-content: space-between;
            position: sticky;
            top: 0;
            z-index: 1000;
            box-shadow: 0 1px 2px rgba(56, 65, 74, 0.08);
        }

        .page-content {
            padding: 1.5rem;
            flex-grow: 1;
        }

        /* Velzon Cards */
        .card {
            background-color: #fff;
            border: 1px solid var(--vz-card-border);
            border-radius: 0.45rem;
            box-shadow: 0 1px 2px rgba(56, 65, 74, 0.05);
            margin-bottom: 1.5rem;
            transition: box-shadow 0.2s ease;
        }

        .card:hover {
            box-shadow: 0 5px 12px rgba(56, 65, 74, 0.08);
        }

        .card-header {
            background-color: transparent;
            border-bottom: 1px solid var(--vz-card-border);
            padding: 1rem 1.25rem;
            display: flex;
            align-items: center;
            justify-content: space-between;
        }

        .card-title {
            font-size: 0.95rem;
            font-weight: 600;
            margin: 0;
            color: #495057;
            display: flex;
            align-items: center;
            gap: 8px;
        }

        /* Badges */
        .badge-soft-primary {
            background-color: rgba(64, 81, 137, 0.12);
            color: #405189;
        }
        .badge-soft-success {
            background-color: rgba(10, 179, 156, 0.12);
            color: #0ab39c;
        }
        .badge-soft-warning {
            background-color: rgba(247, 184, 75, 0.15);
            color: #c78d1f;
        }
        .badge-soft-danger {
            background-color: rgba(240, 101, 72, 0.12);
            color: #f06548;
        }
        .badge-soft-info {
            background-color: rgba(41, 156, 219, 0.12);
            color: #299cdb;
        }

        /* Avatar styles */
        .avatar-sm {
            width: 3rem;
            height: 3rem;
            border-radius: 0.35rem;
            display: flex;
            align-items: center;
            justify-content: center;
        }

        .avatar-xs {
            width: 2rem;
            height: 2rem;
            border-radius: 0.25rem;
            display: flex;
            align-items: center;
            justify-content: center;
        }

        /* Terminal block */
        .terminal-box {
            background: #11141b;
            color: #38ef7d;
            font-family: 'SFMono-Regular', Consolas, 'Liberation Mono', Menlo, Courier, monospace;
            font-size: 0.85rem;
            border-radius: 6px;
            padding: 1rem;
            overflow-x: auto;
            border: 1px solid #2b303c;
        }

        /* Pulsing Dot */
        .pulse-dot {
            width: 9px;
            height: 9px;
            border-radius: 50%;
            display: inline-block;
            margin-right: 6px;
        }
        .pulse-online {
            background-color: #0ab39c;
            box-shadow: 0 0 0 0 rgba(10, 179, 156, 0.7);
            animation: pulse-green 1.8s infinite;
        }
        .pulse-offline {
            background-color: #f06548;
            box-shadow: 0 0 0 0 rgba(240, 101, 72, 0.7);
            animation: pulse-red 1.8s infinite;
        }

        @keyframes pulse-green {
            0% { transform: scale(0.95); box-shadow: 0 0 0 0 rgba(10, 179, 156, 0.7); }
            70% { transform: scale(1); box-shadow: 0 0 0 7px rgba(10, 179, 156, 0); }
            100% { transform: scale(0.95); box-shadow: 0 0 0 0 rgba(10, 179, 156, 0); }
        }

        @keyframes pulse-red {
            0% { transform: scale(0.95); box-shadow: 0 0 0 0 rgba(240, 101, 72, 0.7); }
            70% { transform: scale(1); box-shadow: 0 0 0 7px rgba(240, 101, 72, 0); }
            100% { transform: scale(0.95); box-shadow: 0 0 0 0 rgba(240, 101, 72, 0); }
        }

        @keyframes spin-scan {
            0% { transform: rotate(0deg); }
            100% { transform: rotate(360deg); }
        }

        /* Breadcrumb styling */
        .page-title-box {
            padding: 0 0 1.25rem 0;
            display: flex;
            align-items: center;
            justify-content: space-between;
        }

        .page-title-box h4 {
            font-size: 1.15rem;
            font-weight: 600;
            margin: 0;
            color: #333;
        }

        /* Table custom */
        .table-custom {
            margin-bottom: 0;
        }
        .table-custom th {
            font-size: 11px;
            text-transform: uppercase;
            letter-spacing: .05em;
            color: #878a99;
            background-color: #f9fbfd;
            border-bottom: 1px solid var(--vz-card-border);
            padding: 0.75rem 1rem;
        }
        .table-custom td {
            padding: 0.85rem 1rem;
            vertical-align: middle;
            border-bottom: 1px solid var(--vz-card-border);
        }

        footer {
            padding: 1.25rem 1.5rem;
            background-color: #fff;
            border-top: 1px solid var(--vz-card-border);
            font-size: 0.8rem;
            color: #878a99;
        }

        /* Responsive */
        @media (max-width: 991.98px) {
            .app-menu {
                margin-left: -250px;
            }
            .app-menu.show {
                margin-left: 0;
            }
            .main-content {
                margin-left: 0;
                width: 100%;
            }
        }
    </style>
    @stack('styles')
</head>
<body>
    <div id="layout-wrapper">
        <!-- Sidebar Start -->
        <div class="app-menu navbar-menu" id="sidebarMenu">
            <div class="navbar-brand-box">
                <a href="{{ route('dashboard') }}" class="brand-logo">
                    <span class="brand-logo-icon">
                        <i class="ri-pulse-fill"></i>
                    </span>
                    <span>VELZON <span class="badge bg-primary fs-10 px-1 py-0 fw-normal">OPS</span></span>
                </a>
            </div>

            <ul class="sidebar-menu">
                <li class="menu-title">Main Menu</li>
                <li>
                    <a href="{{ route('dashboard') }}" class="nav-link-custom {{ request()->routeIs('dashboard') ? 'active' : '' }}">
                        <i class="ri-dashboard-2-line"></i>
                        <span>Dashboard Analytics</span>
                    </a>
                </li>
                <li>
                    <a href="{{ route('servers.index') }}" class="nav-link-custom {{ request()->routeIs('servers.*') ? 'active' : '' }}">
                        <i class="ri-server-line"></i>
                        <span>Server Fleet</span>
                    </a>
                </li>
                <li>
                    <a href="{{ route('scan-activity.index') }}" class="nav-link-custom {{ request()->routeIs('scan-activity.*') ? 'active' : '' }}">
                        <i class="ri-radar-line"></i>
                        <span>Scan Activity</span>
                        @if(($activeScanCount ?? 0) > 0)
                            <span class="badge rounded-pill bg-info ms-auto" title="Scans queued or running">{{ $activeScanCount }}</span>
                        @endif
                    </a>
                </li>

                <li class="menu-title">Analysis &amp; Tuning</li>
                <li>
                    <a href="{{ route('scoring.index') }}" class="nav-link-custom {{ request()->routeIs('scoring.*') ? 'active' : '' }}">
                        <i class="ri-medal-line"></i>
                        <span>Server Scoring</span>
                    </a>
                </li>
                <li>
                    <a href="{{ route('recommendations.index') }}" class="nav-link-custom {{ request()->routeIs('recommendations.*') ? 'active' : '' }}">
                        <i class="ri-flashlight-line"></i>
                        <span>Speed Recommendations</span>
                    </a>
                </li>

                <li class="menu-title">Audit Engine</li>
                <li>
                    <a href="{{ route('servers.index') }}" class="nav-link-custom">
                        <i class="ri-shield-check-line"></i>
                        <span>Security &amp; SSH Audit</span>
                    </a>
                </li>
                <li>
                    <a href="{{ route('servers.index') }}" class="nav-link-custom">
                        <i class="ri-file-list-3-line"></i>
                        <span>Web &amp; System Log Analyzer</span>
                    </a>
                </li>
                @can('manage-users')
                <li class="menu-title">Administration</li>
                <li>
                    <a href="{{ route('users.index') }}" class="nav-link-custom {{ request()->routeIs('users.*') ? 'active' : '' }}">
                        <i class="ri-user-settings-line"></i>
                        <span>User Management</span>
                    </a>
                </li>
                @endcan
                @can('view-audit-log')
                <li>
                    <a href="{{ route('audit-logs.index') }}" class="nav-link-custom {{ request()->routeIs('audit-logs.*') ? 'active' : '' }}">
                        <i class="ri-file-shield-2-line"></i>
                        <span>Audit Log</span>
                    </a>
                </li>
                @endcan
                <li class="menu-title">Account</li>
                <li>
                    <form action="{{ route('logout') }}" method="POST" id="sidebarLogoutForm">
                        @csrf
                        <a href="javascript:void(0);" onclick="document.getElementById('sidebarLogoutForm').submit();" class="nav-link-custom text-danger">
                            <i class="ri-logout-box-r-line"></i>
                            <span>Sign Out</span>
                        </a>
                    </form>
                </li>
            </ul>
        </div>
        <!-- Sidebar End -->

        <!-- Main Content Wrapper -->
        <div class="main-content">
            <!-- Header Topbar -->
            <header class="page-topbar">
                <div class="d-flex align-items-center gap-3">
                    <button class="btn btn-sm btn-icon btn-light d-lg-none" id="sidebarToggleBtn">
                        <i class="ri-menu-2-line fs-18"></i>
                    </button>
                </div>

                <div class="d-flex align-items-center gap-3">
                    <div class="dropdown">
                        <button class="btn btn-sm btn-light rounded-circle p-2" type="button" data-bs-toggle="dropdown">
                            <i class="ri-notification-3-line fs-16 text-muted"></i>
                        </button>
                        <div class="dropdown-menu dropdown-menu-end shadow p-2" style="width: 280px;">
                            <h6 class="dropdown-header text-uppercase fs-11">System Notifications</h6>
                            <div class="p-2 border-bottom">
                                <p class="mb-0 fs-12 fw-medium text-dark"><i class="ri-checkbox-circle-line text-success me-1"></i> Audit Engine Ready</p>
                                <small class="text-muted">SSH Scanner, Nginx, Apache &amp; Logs active.</small>
                            </div>
                        </div>
                    </div>
                    <div class="dropdown">
                        <button class="btn btn-light d-flex align-items-center gap-2 p-1 pe-2 border-0 bg-transparent" type="button" data-bs-toggle="dropdown">
                            <div class="avatar-xs bg-primary text-white rounded-circle fw-bold fs-12">
                                {{ strtoupper(substr(Auth::user()->name ?? 'AD', 0, 2)) }}
                            </div>
                            <div class="d-none d-md-block text-start">
                                <div class="fw-semibold fs-13 text-dark">{{ Auth::user()->name ?? 'Admin' }}</div>
                                <small class="text-muted fs-11">{{ Auth::user()->email ?? 'admin' }}</small>
                            </div>
                            <i class="ri-arrow-down-s-line text-muted"></i>
                        </button>
                        <div class="dropdown-menu dropdown-menu-end shadow p-2" style="min-width: 190px;">
                            <h6 class="dropdown-header text-uppercase fs-11">User Account</h6>
                            <div class="dropdown-item-text fs-12 text-muted pb-2 border-bottom">
                                Signed in as <strong class="text-dark">{{ Auth::user()->name ?? 'Admin' }}</strong>
                            </div>
                            <a class="dropdown-item rounded fs-13 py-2 mt-1 {{ request()->routeIs('account.*') ? 'text-primary' : '' }}" href="{{ route('account.security') }}">
                                <i class="ri-shield-keyhole-line me-2 text-primary"></i> Account Security
                                @unless(Auth::user()->hasTwoFactorEnabled())
                                    <span class="badge badge-soft-warning fs-10 ms-1">2FA off</span>
                                @endunless
                            </a>
                            @can('manage-users')
                            <a class="dropdown-item rounded fs-13 py-2 mt-1 {{ request()->routeIs('users.*') ? 'text-primary' : '' }}" href="{{ route('users.index') }}">
                                <i class="ri-user-settings-line me-2 text-primary"></i> User Management
                            </a>
                            @endcan
                            <div class="dropdown-divider my-1"></div>
                            <form action="{{ route('logout') }}" method="POST">
                                @csrf
                                <button type="submit" class="dropdown-item text-danger rounded fs-13 py-2">
                                    <i class="ri-logout-box-r-line me-2"></i> Sign Out
                                </button>
                            </form>
                        </div>
                    </div>
                </div>
            </header>

            <!-- Page Content -->
            <main class="page-content">
                @if(session('success'))
                    <div class="alert alert-success alert-dismissible fade show shadow-sm border-0 mb-3" role="alert">
                        <div class="d-flex align-items-center">
                            <i class="ri-checkbox-circle-fill fs-18 me-2"></i>
                            <div>{{ session('success') }}</div>
                        </div>
                        <button type="button" class="btn-close" data-bs-dismiss="alert" aria-label="Close"></button>
                    </div>
                @endif

                @if(session('warning'))
                    <div class="alert alert-warning alert-dismissible fade show shadow-sm border-0 mb-3" role="alert">
                        <div class="d-flex align-items-center">
                            <i class="ri-alert-fill fs-18 me-2"></i>
                            <div>{{ session('warning') }}</div>
                        </div>
                        <button type="button" class="btn-close" data-bs-dismiss="alert" aria-label="Close"></button>
                    </div>
                @endif

                @if(session('error'))
                    <div class="alert alert-danger alert-dismissible fade show shadow-sm border-0 mb-3" role="alert">
                        <div class="d-flex align-items-center">
                            <i class="ri-error-warning-fill fs-18 me-2"></i>
                            <div>{{ session('error') }}</div>
                        </div>
                        <button type="button" class="btn-close" data-bs-dismiss="alert" aria-label="Close"></button>
                    </div>
                @endif

                @yield('content')
            </main>

            <!-- Footer -->
            <footer class="footer">
                <div class="container-fluid">
                    <div class="row align-items-center">
                        <div class="col-sm-6 text-start">
                            <span>2026 &copy; Velzon Server Management &amp; Speed Optimizer.</span>
                        </div>
                        <div class="col-sm-6 text-end">
                            <span>Framework: <strong class="text-primary">Laravel 11</strong> | Database: <strong class="text-info">MySQL</strong> | Engine: <strong class="text-success">Pure SSH2</strong></span>
                        </div>
                    </div>
                </div>
            </footer>
        </div>
    </div>

    <!-- Global Server Scan Progress Modal: follows the real stage of the background scan -->
    <div class="modal fade" id="globalScanModal" data-bs-backdrop="static" data-bs-keyboard="false" tabindex="-1" aria-hidden="true">
        <div class="modal-dialog modal-dialog-centered">
            <div class="modal-content shadow-lg border-0">
                <div class="modal-body p-4 text-center">
                    <div class="mb-3">
                        <div class="avatar-md mx-auto rounded-circle bg-light d-flex align-items-center justify-content-center text-primary" style="width: 64px; height: 64px;">
                            <i class="ri-radar-fill fs-32 text-primary" id="globalScanIcon" style="animation: spin-scan 2s linear infinite;"></i>
                        </div>
                    </div>
                    <h5 class="fw-bold text-dark mb-1" id="globalScanTitle">Scanning Server Configuration</h5>
                    <p class="text-muted fs-13 mb-3" id="globalScanSubtitle">Queuing the scan...</p>

                    <div class="progress mb-3" style="height: 10px;">
                        <div class="progress-bar progress-bar-striped progress-bar-animated bg-primary" id="globalScanProgressBar" role="progressbar" style="width: 5%;"></div>
                    </div>

                    <div class="p-3 bg-light rounded text-start fs-12 border" id="globalScanSteps">
                        <div class="d-flex align-items-center mb-2 text-muted" data-scan-step="queued">
                            <span class="scan-step-icon me-2"><i class="ri-time-line"></i></span>
                            <span>Queued, waiting for the queue worker</span>
                        </div>
                        @foreach(\App\Models\Server::SCAN_STEPS as $stepKey => $stepLabel)
                            <div class="d-flex align-items-center text-muted {{ $loop->last ? '' : 'mb-2' }}" data-scan-step="{{ $stepKey }}">
                                <span class="scan-step-icon me-2"><i class="ri-time-line"></i></span>
                                <span>{{ $stepLabel }}</span>
                            </div>
                        @endforeach
                    </div>

                    <div class="alert alert-warning text-start fs-12 py-2 mt-3 mb-0 d-none" id="globalScanWorkerWarning">
                        <i class="ri-error-warning-line me-1"></i>
                        <strong>The queue worker does not seem to be running.</strong>
                        Start <code>start-app.bat</code> or run <code>php artisan queue:work --timeout=660 --tries=1</code> in a separate terminal; the scan starts as soon as it is up.
                    </div>

                    <div class="d-flex justify-content-between align-items-center mt-3">
                        <small class="text-muted fs-11 text-start" id="globalScanFooter">This dialog follows the scan and closes when it finishes.</small>
                        <div class="d-flex gap-2 ms-2">
                            <button type="button" class="btn btn-sm btn-outline-danger text-nowrap d-none" id="globalScanCancelBtn">
                                <i class="ri-stop-circle-line me-1"></i> Cancel scan
                            </button>
                            <button type="button" class="btn btn-sm btn-light border text-nowrap" data-bs-dismiss="modal">
                                <i class="ri-eye-off-line me-1"></i> Run in background
                            </button>
                        </div>
                    </div>
                </div>
            </div>
        </div>
    </div>

    <!-- Bootstrap 5 JS Bundle -->
    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js"></script>
    
    <!-- ApexCharts JS -->
    <script src="https://cdn.jsdelivr.net/npm/apexcharts@3.49.0/dist/apexcharts.min.js"></script>

    <script>
        // Toggle mobile sidebar
        const sidebarToggle = document.getElementById('sidebarToggleBtn');
        const sidebar = document.getElementById('sidebarMenu');
        if (sidebarToggle && sidebar) {
            sidebarToggle.addEventListener('click', () => {
                sidebar.classList.toggle('show');
            });
        }

        // Copy to clipboard helper
        function copyToClipboard(text, btnElement) {
            navigator.clipboard.writeText(text).then(() => {
                const originalHtml = btnElement.innerHTML;
                btnElement.innerHTML = '<i class="ri-check-line"></i> Copied!';
                btnElement.classList.remove('btn-outline-primary', 'btn-light');
                btnElement.classList.add('btn-success');
                setTimeout(() => {
                    btnElement.innerHTML = originalHtml;
                    btnElement.classList.remove('btn-success');
                    btnElement.classList.add('btn-light');
                }, 2000);
            });
        }

        // Server scan progress dialog. Scans run in the background queue; the dialog polls the
        // real scan stage until the scan ends, then reloads the page to show the results.
        const scanStepKeys = ['queued', ...@json(array_keys(\App\Models\Server::SCAN_STEPS))];

        function renderScanStep(currentStep) {
            const currentIndex = Math.max(0, scanStepKeys.indexOf(currentStep));
            document.querySelectorAll('#globalScanSteps [data-scan-step]').forEach(function(row) {
                const index = scanStepKeys.indexOf(row.dataset.scanStep);
                const icon = row.querySelector('.scan-step-icon');
                row.classList.remove('text-muted', 'text-success', 'text-dark', 'fw-medium');
                if (index < currentIndex) {
                    row.classList.add('text-success');
                    icon.innerHTML = '<i class="ri-checkbox-circle-fill fs-15"></i>';
                } else if (index === currentIndex) {
                    row.classList.add('text-dark', 'fw-medium');
                    icon.innerHTML = '<span class="spinner-border spinner-border-sm text-primary"></span>';
                } else {
                    row.classList.add('text-muted');
                    icon.innerHTML = '<i class="ri-time-line"></i>';
                }
            });

            const bar = document.getElementById('globalScanProgressBar');
            if (bar) {
                bar.style.width = Math.round(((currentIndex + 0.5) / scanStepKeys.length) * 100) + '%';
            }
        }

        function openScanModal(serverName, subtitle) {
            const modalEl = document.getElementById('globalScanModal');
            if (!modalEl || typeof bootstrap === 'undefined') {
                return;
            }
            document.getElementById('globalScanTitle').innerText = serverName ? 'Scanning ' + serverName : 'Scanning Server Configuration';
            document.getElementById('globalScanSubtitle').innerText = subtitle;
            renderScanStep('queued');
            bootstrap.Modal.getOrCreateInstance(modalEl).show();
        }

        /**
         * @param {'completed'|'failed'|'cancelled'} outcome
         */
        function finishScanModal(outcome, message) {
            const succeeded = outcome === 'completed';
            document.querySelectorAll('#globalScanSteps [data-scan-step]').forEach(function(row) {
                const icon = row.querySelector('.scan-step-icon');
                if (succeeded) {
                    row.classList.remove('text-muted', 'text-dark', 'fw-medium');
                    row.classList.add('text-success');
                    icon.innerHTML = '<i class="ri-checkbox-circle-fill fs-15"></i>';
                } else if (icon.querySelector('.spinner-border')) {
                    // The stage that was running when the scan stopped.
                    row.classList.remove('text-dark');
                    row.classList.add(outcome === 'cancelled' ? 'text-secondary' : 'text-danger');
                    icon.innerHTML = outcome === 'cancelled' ? '<i class="ri-stop-circle-fill fs-15"></i>' : '<i class="ri-close-circle-fill fs-15"></i>';
                }
            });
            const bar = document.getElementById('globalScanProgressBar');
            bar.style.width = '100%';
            bar.classList.remove('progress-bar-animated', 'bg-primary');
            bar.classList.add({completed: 'bg-success', cancelled: 'bg-secondary', failed: 'bg-danger'}[outcome]);
            document.getElementById('globalScanIcon').style.animation = 'none';
            document.getElementById('globalScanCancelBtn').classList.add('d-none');
            document.getElementById('globalScanSubtitle').innerText = {
                completed: 'Scan completed. Loading the results...',
                cancelled: 'Scan cancelled. The previous results are kept.',
                failed: 'Scan failed: ' + (message || 'unknown error'),
            }[outcome];
            setTimeout(function() { window.location.reload(); }, outcome === 'failed' ? 4000 : 1500);
        }

        /**
         * Show the progress dialog for a queued/running scan and follow it until it ends.
         * cancelUrl is null for users who may not cancel scans.
         */
        window.watchScan = function(statusUrl, serverName, cancelUrl) {
            openScanModal(serverName, 'Waiting for the scan to start...');
            const subtitle = document.getElementById('globalScanSubtitle');
            const workerWarning = document.getElementById('globalScanWorkerWarning');
            const cancelBtn = document.getElementById('globalScanCancelBtn');

            cancelBtn.classList.toggle('d-none', !cancelUrl);
            cancelBtn.disabled = false;
            cancelBtn.onclick = function() {
                if (!confirm('Cancel the scan of ' + serverName + '? Nothing from this scan will be saved.')) {
                    return;
                }
                cancelBtn.disabled = true;
                cancelBtn.innerHTML = '<span class="spinner-border spinner-border-sm me-1"></span> Cancelling...';
                fetch(cancelUrl, {
                    method: 'POST',
                    headers: {'Accept': 'application/json', 'X-CSRF-TOKEN': document.querySelector('meta[name="csrf-token"]').content},
                }).then(function(response) { return response.json(); })
                    .then(function(data) { subtitle.innerText = data.message; })
                    .catch(function() { cancelBtn.disabled = false; });
            };

            (function poll() {
                fetch(statusUrl, {headers: {'Accept': 'application/json'}})
                    .then(function(response) { return response.json(); })
                    .then(function(data) {
                        workerWarning.classList.toggle('d-none', !data.waiting_for_worker);
                        document.getElementById('queueWorkerWarning')?.classList.toggle('d-none', !data.waiting_for_worker);

                        if (data.in_progress) {
                            const running = data.scan_state === 'running';
                            renderScanStep(running ? (data.scan_step || 'connecting') : 'queued');
                            if (data.cancel_requested) {
                                subtitle.innerText = 'Cancelling: the scan stops at the next stage...';
                                cancelBtn.disabled = true;
                            } else {
                                subtitle.innerText = running ? 'Auditing the server over SSH. This can take a few minutes.' : 'Waiting for the queue worker to pick up the scan...';
                            }
                            setTimeout(poll, 2000);

                            return;
                        }

                        finishScanModal(data.last_outcome || (data.status === 'error' ? 'failed' : 'completed'), data.last_error);
                    })
                    .catch(function() { setTimeout(poll, 4000); });
            })();
        };

        document.addEventListener('DOMContentLoaded', function() {
            // Scan buttons: queue the scan with fetch and keep one dialog open until the scan ends
            // (a normal form post would reload the page and make the dialog appear twice).
            document.querySelectorAll('form[action$="/scan"]').forEach(function(form) {
                form.addEventListener('submit', function(event) {
                    event.preventDefault();
                    const btn = form.querySelector('button[type="submit"]') || form.querySelector('button');
                    if (btn) {
                        btn.disabled = true;
                        btn.style.pointerEvents = 'none';
                        btn.innerHTML = '<span class="spinner-border spinner-border-sm text-success me-1" role="status"></span> Scanning...';
                    }
                    openScanModal(form.getAttribute('data-server-name') || '', 'Queuing the scan...');

                    fetch(form.action, {
                        method: 'POST',
                        headers: {'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest'},
                        body: new FormData(form),
                    })
                        .then(function(response) {
                            if (!response.ok) {
                                throw new Error(response.status);
                            }
                            return response.json();
                        })
                        .then(function(data) {
                            watchScan(data.watch.url, data.watch.name, data.watch.cancel_url);
                        })
                        .catch(function() {
                            // Expired session, lost connection...: fall back to a normal post (no submit event).
                            form.submit();
                        });
                });
            });

            @if(session('scan_watch'))
                watchScan(@json(session('scan_watch')['url']), @json(session('scan_watch')['name']), @json(session('scan_watch')['cancel_url'] ?? null));
            @endif

            // Global Progress Indicator for Test SSH forms
            document.querySelectorAll('form[action*="/test-connection"]').forEach(function(form) {
                form.addEventListener('submit', function() {
                    const btn = form.querySelector('button[type="submit"]') || form.querySelector('button');
                    if (btn) {
                        btn.disabled = true;
                        btn.style.pointerEvents = 'none';
                        btn.innerHTML = '<span class="spinner-border spinner-border-sm text-primary me-1" role="status"></span> Testing...';
                    }
                });
            });
        });
    </script>
    @stack('scripts')
</body>
</html>
