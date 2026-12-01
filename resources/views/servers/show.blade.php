@extends('layouts.app')

@section('title', $server->name . ' - Server Details & Audit')

@section('content')
<div class="container-fluid p-0">
    <!-- Server Top Header Banner -->
    <div class="card bg-white shadow-sm border mb-4">
        <div class="card-body p-4">
            <div class="d-flex flex-column flex-lg-row align-items-lg-center justify-content-between gap-3">
                <div class="d-flex align-items-center gap-3">
                    <div class="avatar-sm rounded-3 bg-primary text-white d-flex align-items-center justify-content-center fs-24 flex-shrink-0">
                        <i class="ri-server-line"></i>
                    </div>
                    <div>
                        <div class="d-flex align-items-center gap-2">
                            <h4 class="fw-bold mb-0 text-dark">{{ $server->name }}</h4>
                            @if($server->status === 'online')
                                <span class="badge badge-soft-success fs-12 px-2 py-1"><span class="pulse-dot pulse-online"></span> SSH Connected</span>
                            @elseif($server->status === 'error')
                                <span class="badge badge-soft-danger fs-12 px-2 py-1"><span class="pulse-dot pulse-offline"></span> Connection Error</span>
                            @else
                                <span class="badge bg-light text-muted border fs-12 px-2 py-1">Pending Scan</span>
                            @endif
                            @if($server->isScanInProgress())
                                <span class="badge badge-soft-info fs-12 px-2 py-1" id="scanInProgressBadge">
                                    <span class="spinner-border spinner-border-sm me-1" style="width: .7rem; height: .7rem;"></span>
                                    {{ $server->scan_cancel_requested_at ? 'Cancelling…' : ($server->scan_state === 'queued' ? 'Scan queued…' : 'Scanning…') }}
                                </span>
                                @can('manage-servers')
                                    @unless($server->scan_cancel_requested_at)
                                        <form action="{{ route('servers.scan.cancel', $server) }}" method="POST" class="d-inline" onsubmit="return confirm('Cancel the scan of this server? Nothing from this scan will be saved.');">
                                            @csrf
                                            <button type="submit" class="btn btn-sm btn-outline-danger py-0 px-2 fs-12"><i class="ri-stop-circle-line"></i> Cancel scan</button>
                                        </form>
                                    @endunless
                                @endcan
                            @endif
                        </div>
                        <div class="text-muted fs-12 mt-1">
                            <span class="font-monospace text-dark fw-semibold"><i class="ri-terminal-line text-primary"></i> {{ $server->ssh_username . '@' . $server->ip_address . ':' . $server->ssh_port }}</span>
                            <span class="mx-2">•</span>
                            <span><i class="ri-ubuntu-line text-danger"></i> {{ $server->os_info ?: 'Linux (Undetected)' }}</span>
                            <span class="mx-2">•</span>
                            <span><i class="ri-time-line text-info"></i> Uptime: {{ $server->uptime ?: 'N/A' }}</span>
                        </div>
                        <div class="text-muted fs-11 mt-1 d-flex flex-wrap align-items-center gap-2">
                            <i class="ri-fingerprint-line text-primary"></i>
                            @if($server->ssh_host_key_fingerprint)
                                <span>Host key: <span class="font-monospace text-dark">{{ $server->ssh_host_key_algorithm }} {{ $server->ssh_host_key_fingerprint }}</span>
                                    (trusted {{ $server->ssh_host_key_trusted_at?->diffForHumans() }})</span>
                                @can('reset-host-keys')
                                    <form action="{{ route('servers.reset-host-key', $server) }}" method="POST" class="d-inline-flex align-items-center gap-1"
                                          onsubmit="return confirm('Only reset the host key if you know the server was reinstalled or its keys were rotated. Continue?')">
                                        @csrf
                                        <input type="text" name="expected_fingerprint" class="form-control form-control-sm font-monospace fs-11 py-0 @error('expected_fingerprint') is-invalid @enderror" style="width: 260px;"
                                               placeholder="New SHA256:… (recommended)" maxlength="100"
                                               title="Run on the server console: ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub. Leave empty to trust the key presented on the next connection.">
                                        <button type="submit" class="btn btn-link btn-sm p-0 fs-11 text-danger">Reset host key</button>
                                    </form>
                                    @error('expected_fingerprint')
                                        <div class="text-danger fs-11">{{ $message }}</div>
                                    @enderror
                                @endcan
                            @else
                                <span>Host key: not trusted yet (it is pinned on the next connection)</span>
                            @endif
                        </div>
                    </div>
                </div>

                <!-- Top Action Buttons -->
                <div class="d-flex flex-wrap align-items-center gap-2">
                    @can('manage-servers')
                    <form action="{{ route('servers.scan', $server) }}" method="POST" data-server-name="{{ $server->name }}">
                        @csrf
                        <button type="submit" class="btn btn-success" @disabled($server->isScanInProgress())>
                            <i class="ri-radar-line align-middle me-1"></i> Scan Server Now
                        </button>
                    </form>

                    <button type="button" class="btn btn-outline-primary" id="btnTestConn" onclick="runTestConnection()">
                        <i class="ri-wifi-line align-middle me-1"></i> Test SSH
                    </button>

                    <a href="{{ route('servers.generate-script', $server) }}" class="btn btn-light border text-primary" title="Download Shell Script to Apply All Optimizations">
                        <i class="ri-file-download-line align-middle me-1"></i> Download Fix Script (.sh)
                    </a>

                    <a href="{{ route('servers.edit', $server) }}" class="btn btn-light border">
                        <i class="ri-edit-line align-middle me-1"></i> Change Credential
                    </a>
                    @else
                    <span class="badge bg-light text-muted border"><i class="ri-eye-line align-middle me-1"></i> Read-only access</span>
                    @endcan
                </div>
            </div>

            @if($server->last_error)
                <div class="alert alert-danger mt-3 mb-0 py-2 fs-12">
                    <i class="ri-error-warning-fill me-1"></i> <strong>Last Error Log:</strong> {{ $server->last_error }}
                </div>
            @endif

            @if($server->scan_state === 'queued')
                <div class="alert alert-warning mt-3 mb-0 py-2 fs-12 {{ $server->isWaitingForQueueWorker() ? '' : 'd-none' }}" id="queueWorkerWarning">
                    <i class="ri-time-line me-1"></i>
                    <strong>The scan is still waiting in the queue</strong>
                    (requested {{ $server->scan_state_changed_at?->diffForHumans() }}).
                    Scans run in the background queue worker, which does not seem to be running.
                    Start the application with <code>start-app.bat</code>, or run
                    <code>php artisan queue:work --timeout=660 --tries=1</code> in a separate terminal and keep it open.
                    The queued scan starts as soon as the worker is up.
                </div>
            @endif

            @php
                $lastScan = $server->latestScan;
                $incompleteChecks = $lastScan?->incomplete_checks ?? [];
                $privilegeLabels = ['root' => 'logged in as root', 'sudo' => 'via sudo', 'su' => 'via su'];
            @endphp
            @if($lastScan && $lastScan->privilege_method)
                @if($lastScan->privilege_method !== 'none' && $incompleteChecks)
                    <div class="alert alert-warning mt-3 mb-0 py-2 fs-12">
                        <i class="ri-shield-user-line me-1"></i>
                        <strong>Some settings could not be read:</strong>
                        the scan had root access ({{ $privilegeLabels[$lastScan->privilege_method] ?? $lastScan->privilege_method }}), but these still failed: {{ implode(', ', $incompleteChecks) }}.
                        @if(in_array('MySQL/MariaDB settings', $incompleteChecks, true))
                            <div class="mt-1">
                                MySQL refused the login of the server's root user, usually because the MySQL root account has a password.
                                Give the scan its own read-only account in <code>/root/.my.cnf</code> (keep it <code>chmod 600</code>), then scan again:
                                <div class="terminal-box mt-1">mysql -u root -p -e "CREATE USER 'audit'@'localhost' IDENTIFIED BY 'a-strong-password'; GRANT SELECT ON mysql.user TO 'audit'@'localhost';"
printf '[client]\nuser=audit\npassword=a-strong-password\n' | sudo tee /root/.my.cnf >/dev/null && sudo chmod 600 /root/.my.cnf</div>
                                <div class="text-muted">If <code>/root/.my.cnf</code> already exists, add the lines to it instead of overwriting it.</div>
                            </div>
                        @endif
                    </div>
                @elseif($lastScan->privilege_method === 'none')
                    <div class="alert alert-warning mt-3 mb-0 py-2 fs-12">
                        <i class="ri-shield-user-line me-1"></i>
                        <strong>Last scan was incomplete:</strong>
                        {{ $lastScan->privilege_error ?: 'The scan ran without root access.' }}
                        @if($incompleteChecks)
                            <div class="mt-1">Could not be verified: {{ implode(', ', $incompleteChecks) }}.</div>
                        @endif
                        @can('manage-servers')
                            <div class="mt-1">Set the <strong>sudo</strong> or <strong>su</strong> method in <a href="{{ route('servers.edit', $server) }}" class="alert-link">Change Credential</a>, then scan again.</div>
                        @endcan
                    </div>
                @else
                    <div class="mt-3 fs-12 text-success">
                        <i class="ri-shield-check-line me-1"></i> Last scan ran with root access ({{ $privilegeLabels[$lastScan->privilege_method] ?? $lastScan->privilege_method }}).
                    </div>
                @endif
            @endif
        </div>
    </div>

    <!-- Health & Metric Overview Cards -->
    <div class="row mb-4">
        <!-- Radial Performance Gauge -->
        <div class="col-xl-3 col-md-6 mb-3 mb-xl-0">
            <div class="card h-100 shadow-sm border">
                <div class="card-body text-center p-3 d-flex flex-column justify-content-between">
                    <h6 class="text-uppercase fs-12 fw-semibold text-muted mb-0">Speed &amp; Performance Score</h6>
                    
                    <div class="position-relative d-inline-flex align-items-center justify-content-center my-2">
                        <svg width="125" height="125" viewBox="0 0 100 100">
                            <circle cx="50" cy="50" r="40" stroke="#f0f2f5" stroke-width="8" fill="none" />
                            <circle cx="50" cy="50" r="40" stroke="{{ $server->performance_score >= 80 ? '#0ab39c' : ($server->performance_score >= 60 ? '#f7b84b' : '#f06548') }}" 
                                    stroke-width="8" 
                                    stroke-dasharray="251.2" 
                                    stroke-dashoffset="{{ 251.2 * (1 - max(0, min(100, $server->performance_score ?? 0)) / 100) }}" 
                                    stroke-linecap="round" 
                                    fill="none" 
                                    transform="rotate(-90 50 50)" 
                                    style="transition: stroke-dashoffset 0.8s ease;" />
                        </svg>
                        <div class="position-absolute text-center">
                            <h3 class="mb-0 fw-bold {{ $server->performance_score >= 80 ? 'text-success' : ($server->performance_score >= 60 ? 'text-warning' : 'text-danger') }}">
                                {{ $server->performance_score ?? 0 }}<span class="fs-12 fw-normal text-muted">%</span>
                            </h3>
                            <span class="fs-10 text-muted text-uppercase fw-semibold">Index</span>
                        </div>
                    </div>

                    <p class="fs-12 text-muted mb-0">
                        @if($server->performance_score >= 85)
                            <span class="text-success fw-bold"><i class="ri-checkbox-circle-fill"></i> Highly Optimized</span>
                        @elseif($server->performance_score >= 65)
                            <span class="text-warning fw-bold"><i class="ri-alert-fill"></i> Needs Tuning</span>
                        @else
                            <span class="text-danger fw-bold"><i class="ri-close-circle-fill"></i> Critical Bottlenecks</span>
                        @endif
                    </p>
                </div>
            </div>
        </div>

        <!-- Radial Security Gauge -->
        <div class="col-xl-3 col-md-6 mb-3 mb-xl-0">
            <div class="card h-100 shadow-sm border">
                <div class="card-body text-center p-3 d-flex flex-column justify-content-between">
                    <h6 class="text-uppercase fs-12 fw-semibold text-muted mb-0">Security &amp; Hardening Score</h6>
                    
                    <div class="position-relative d-inline-flex align-items-center justify-content-center my-2">
                        <svg width="125" height="125" viewBox="0 0 100 100">
                            <circle cx="50" cy="50" r="40" stroke="#f0f2f5" stroke-width="8" fill="none" />
                            <circle cx="50" cy="50" r="40" stroke="{{ $server->security_score >= 80 ? '#0ab39c' : ($server->security_score >= 60 ? '#405189' : '#f06548') }}" 
                                    stroke-width="8" 
                                    stroke-dasharray="251.2" 
                                    stroke-dashoffset="{{ 251.2 * (1 - max(0, min(100, $server->security_score ?? 0)) / 100) }}" 
                                    stroke-linecap="round" 
                                    fill="none" 
                                    transform="rotate(-90 50 50)" 
                                    style="transition: stroke-dashoffset 0.8s ease;" />
                        </svg>
                        <div class="position-absolute text-center">
                            <h3 class="mb-0 fw-bold {{ $server->security_score >= 80 ? 'text-success' : ($server->security_score >= 60 ? 'text-primary' : 'text-danger') }}">
                                {{ $server->security_score ?? 0 }}<span class="fs-12 fw-normal text-muted">%</span>
                            </h3>
                            <span class="fs-10 text-muted text-uppercase fw-semibold">Audit</span>
                        </div>
                    </div>

                    <p class="fs-12 text-muted mb-0">
                        @if($server->security_score >= 85)
                            <span class="text-success fw-bold"><i class="ri-shield-check-fill"></i> Hardened</span>
                        @elseif($server->security_score >= 65)
                            <span class="text-warning fw-bold"><i class="ri-shield-line"></i> Moderate</span>
                        @else
                            <span class="text-danger fw-bold"><i class="ri-shield-alert-fill"></i> Vulnerable</span>
                        @endif
                    </p>
                </div>
            </div>
        </div>

        <!-- System Resources (RAM & Swap) -->
        <div class="col-xl-3 col-md-6 mb-3 mb-xl-0">
            <div class="card h-100 shadow-sm border">
                <div class="card-body p-3 d-flex flex-column justify-content-between">
                    <div>
                        <div class="d-flex justify-content-between align-items-center mb-1">
                            <span class="text-uppercase fs-12 fw-semibold text-muted">RAM Memory</span>
                            <span class="fw-bold fs-13 {{ $server->ram_usage_percentage > 85 ? 'text-danger' : 'text-primary' }}">{{ $server->ram_usage_percentage }}% Used</span>
                        </div>
                        <div class="progress mb-2" style="height: 8px;">
                            <div class="progress-bar {{ $server->ram_usage_percentage > 85 ? 'bg-danger' : 'bg-primary' }}" style="width: {{ $server->ram_usage_percentage }}%;"></div>
                        </div>
                        <div class="fs-11 text-muted d-flex justify-content-between">
                            <span>Used: {{ $server->ram_used_mb }} MB</span>
                            <span>Total: {{ $server->ram_total_mb }} MB</span>
                        </div>
                    </div>

                    <div class="border-top pt-2 mt-2">
                        <div class="d-flex justify-content-between align-items-center mb-1">
                            <span class="text-uppercase fs-12 fw-semibold text-muted">Swap Memory</span>
                            <span class="fw-bold fs-12 text-dark">{{ $server->latestScan->system_config['swap_total_mb'] ?? 0 }} MB</span>
                        </div>
                        <div class="fs-11 text-muted">
                            @if(($server->latestScan->system_config['swap_total_mb'] ?? 0) == 0)
                                <span class="text-danger fw-semibold"><i class="ri-close-circle-line"></i> No Swap (OOM Risk)</span>
                            @else
                                <span class="text-success"><i class="ri-checkbox-circle-line"></i> Swap Active</span>
                            @endif
                        </div>
                    </div>
                </div>
            </div>
        </div>

        <!-- Storage & Load Average -->
        <div class="col-xl-3 col-md-6 mb-3 mb-xl-0">
            <div class="card h-100 shadow-sm border">
                <div class="card-body p-3 d-flex flex-column justify-content-between">
                    <div>
                        <div class="d-flex justify-content-between align-items-center mb-1">
                            <span class="text-uppercase fs-12 fw-semibold text-muted">Root Storage (/)</span>
                            <span class="fw-bold fs-13 text-info">{{ $server->disk_usage_percentage }}% Used</span>
                        </div>
                        <div class="progress mb-2" style="height: 8px;">
                            <div class="progress-bar bg-info" style="width: {{ $server->disk_usage_percentage }}%;"></div>
                        </div>
                        <div class="fs-11 text-muted d-flex justify-content-between">
                            <span>Used: {{ $server->disk_used_gb }} GB</span>
                            <span>Total: {{ $server->disk_total_gb }} GB</span>
                        </div>
                    </div>

                    <div class="border-top pt-2 mt-2">
                        <div class="d-flex justify-content-between align-items-center mb-1">
                            <span class="text-uppercase fs-12 fw-semibold text-muted">Load Average</span>
                            <span class="font-monospace fw-bold fs-12 text-dark">{{ $server->load_average ?: 'N/A' }}</span>
                        </div>
                        <div class="fs-11 text-muted">
                            <span>CPU: {{ $server->cpu_cores ?: 1 }} Cores ({{ $server->latestScan->system_config['cpu_model'] ?? 'CPU' }})</span>
                        </div>
                    </div>
                </div>
            </div>
        </div>
    </div>

    <!-- Velzon Nav Tabs -->
    <ul class="nav nav-tabs nav-tabs-custom nav-success mb-3" role="tablist">
        <li class="nav-item">
            <a class="nav-link active fw-semibold" data-bs-toggle="tab" href="#tab-recommendations" role="tab">
                <i class="ri-flashlight-line me-1"></i> Speed Recommendations &amp; Tuning
                <span class="badge bg-danger ms-1">{{ $server->recommendations->where('status', \App\Models\ServerRecommendation::Open)->count() }}</span>
            </a>
        </li>
        <li class="nav-item">
            <a class="nav-link fw-semibold" data-bs-toggle="tab" href="#tab-webserver" role="tab">
                <i class="ri-global-line me-1"></i> Nginx &amp; Apache Configuration
            </a>
        </li>
        <li class="nav-item">
            <a class="nav-link fw-semibold" data-bs-toggle="tab" href="#tab-security" role="tab">
                <i class="ri-shield-keyhole-line me-1"></i> Security &amp; SSH Audit
            </a>
        </li>
        <li class="nav-item">
            <a class="nav-link fw-semibold" data-bs-toggle="tab" href="#tab-logs" role="tab">
                <i class="ri-file-list-3-line me-1"></i> Log Reading &amp; Analysis
                <span class="badge bg-secondary ms-1">{{ $server->logs->count() }} Files</span>
            </a>
        </li>
        @can('use-terminal')
        <li class="nav-item">
            <a class="nav-link fw-semibold" data-bs-toggle="tab" href="#tab-terminal" role="tab">
                <i class="ri-terminal-box-line me-1"></i> Interactive SSH Terminal
            </a>
        </li>
        @endcan
        <li class="nav-item">
            <a class="nav-link fw-semibold" data-bs-toggle="tab" href="#tab-history" role="tab">
                <i class="ri-history-line me-1"></i> Recommendation History
                <span class="badge bg-secondary ms-1">{{ $server->recommendationEvents->count() }}</span>
            </a>
        </li>
    </ul>

    <!-- Tab Contents -->
    <div class="tab-content text-muted">
        <!-- ========================================== -->
        <!-- TAB 1: SPEED RECOMMENDATIONS & TUNING -->
        <!-- ========================================== -->
        <div class="tab-pane active" id="tab-recommendations" role="tabpanel">
            <div class="card shadow-sm border">
                <div class="card-header bg-white d-flex flex-wrap justify-content-between align-items-center gap-2">
                    <div>
                        <h5 class="card-title text-dark mb-1">
                            <i class="ri-speed-up-line text-success"></i> Action Plan: Speed Optimization &amp; Error Remediation
                        </h5>
                        <p class="text-muted fs-12 mb-0">Automated recommendations calculated from configuration audits (Nginx, Apache, PHP) and log error analysis.</p>
                    </div>
                    @can('manage-servers')
                    <div class="d-flex align-items-center gap-2">
                        <a href="{{ route('servers.generate-script', $server) }}" class="btn btn-sm btn-primary">
                            <i class="ri-download-2-line align-middle me-1"></i> Download Remediation Script
                        </a>
                    </div>
                    @endcan
                </div>
                <div class="card-body p-0">
                    <div class="list-group list-group-flush">
                        @php
                            $openRecommendations = $server->recommendations->where('status', \App\Models\ServerRecommendation::Open)->values();
                            $closedRecommendations = $server->recommendations->where('status', '!=', \App\Models\ServerRecommendation::Open)->values();
                            $fixedCount = $closedRecommendations->where('status', \App\Models\ServerRecommendation::Fixed)->count();
                            $acceptedCount = $closedRecommendations->where('status', \App\Models\ServerRecommendation::Accepted)->count();
                        @endphp
                        @if($openRecommendations->isEmpty())
                            <div class="p-5 text-center text-muted">
                                <i class="ri-checkbox-circle-fill text-success fs-36 d-block mb-2"></i>
                                <h6 class="fw-bold">No open issues</h6>
                                <p class="fs-12 mb-0">{{ $closedRecommendations->isEmpty() ? 'Your server configurations and logs are running in prime condition.' : 'Every remaining finding is marked fixed or accepted as an exception.' }}</p>
                            </div>
                        @endif
                        @foreach($openRecommendations->concat($closedRecommendations) as $rec)
                            @if(! $rec->isOpen() && $loop->index === $openRecommendations->count())
                                <div class="list-group-item p-2 text-center bg-light">
                                    <button type="button" class="btn btn-sm btn-link text-muted text-decoration-none" onclick="document.querySelectorAll('.resolved-recommendation').forEach((el) => el.classList.toggle('d-none'))">
                                        <i class="ri-eye-line align-middle"></i> Show / hide {{ $fixedCount }} fixed, {{ $acceptedCount }} accepted
                                    </button>
                                </div>
                            @endif
                            <div class="list-group-item p-3 {{ $rec->isOpen() ? '' : 'bg-light opacity-75 resolved-recommendation d-none' }}">
                                <div class="d-flex flex-column flex-md-row justify-content-between align-items-start gap-2 mb-2">
                                    <div class="d-flex align-items-center gap-2">
                                        @if($rec->severity === 'critical')
                                            <span class="badge badge-soft-danger px-2 py-1 fs-11 text-uppercase fw-bold"><i class="ri-alarm-warning-fill"></i> Critical</span>
                                        @elseif($rec->severity === 'warning')
                                            <span class="badge badge-soft-warning px-2 py-1 fs-11 text-uppercase fw-bold"><i class="ri-alert-fill"></i> Warning</span>
                                        @else
                                            <span class="badge badge-soft-info px-2 py-1 fs-11 text-uppercase fw-bold"><i class="ri-information-fill"></i> Info</span>
                                        @endif

                                        <span class="badge bg-light text-dark border fs-11 text-uppercase">{{ $rec->category }}</span>

                                        <h6 class="mb-0 fw-bold text-dark fs-14 {{ $rec->status === \App\Models\ServerRecommendation::Fixed ? 'text-decoration-line-through' : '' }}">
                                            {{ $rec->title }}
                                        </h6>
                                    </div>

                                    <div>
                                        @include('recommendations.partials.status-actions')
                                    </div>
                                </div>

                                <p class="text-muted fs-13 mb-3">{{ $rec->description }}</p>

                                @include('recommendations.partials.status-details')

                                <div class="row g-2 mb-3">
                                    <div class="col-md-6">
                                        <div class="p-2 border rounded bg-light fs-12">
                                            <div class="text-muted fw-semibold mb-1">Current Value:</div>
                                            <code class="text-danger fw-bold">{{ $rec->current_value }}</code>
                                        </div>
                                    </div>
                                    <div class="col-md-6">
                                        <div class="p-2 border rounded bg-light fs-12">
                                            <div class="text-muted fw-semibold mb-1">Target Optimal Value:</div>
                                            <code class="text-success fw-bold">{{ $rec->recommended_value }}</code>
                                        </div>
                                    </div>
                                </div>

                                <div class="p-2 bg-success-subtle text-success rounded fs-12 mb-3 fw-medium" style="background-color: rgba(10, 179, 156, 0.08);">
                                    <i class="ri-line-chart-line me-1"></i> <strong>Performance Impact:</strong> {{ $rec->impact }}
                                </div>

                                @include('recommendations.partials.reference')

                                @if($rec->fix_command)
                                    <div>
                                        <div class="d-flex justify-content-between align-items-center mb-1">
                                            <span class="fs-11 text-uppercase fw-semibold text-muted font-monospace"><i class="ri-terminal-line"></i> {{ $rec->category === 'log_issue' ? 'Suggested Command (check before running):' : 'Automated Bash Command for Fix:' }}</span>
                                            <button type="button" class="btn btn-sm btn-light border py-0 px-2 fs-11" data-copy="{{ $rec->fix_command }}" onclick="copyToClipboard(this.dataset.copy, this)">
                                                <i class="ri-file-copy-line"></i> Copy Command
                                            </button>
                                        </div>
                                        <div class="terminal-box py-2 px-3 fs-12 font-monospace" style="white-space: pre-wrap;">{{ $rec->fix_command }}</div>
                                        @if($rec->category === 'log_issue')
                                            <p class="text-muted fs-12 mt-2 mb-0"><i class="ri-information-line"></i> This alert comes from the server's log. It stays after a rescan as long as the incident is still in the recent log lines, even when the cause is fixed. Once you have dealt with it, click <strong>Mark Fixed</strong>.</p>
                                        @endif
                                    </div>
                                @endif
                            </div>
                        @endforeach
                    </div>
                </div>
            </div>
        </div>

        <!-- ========================================== -->
        <!-- TAB 2: AUDIT WEB SERVER (NGINX & APACHE & PHP) -->
        <!-- ========================================== -->
        <div class="tab-pane" id="tab-webserver" role="tabpanel">
            @php
                $nginx = $server->latestScan->nginx_config ?? [];
                $apache = $server->latestScan->apache_config ?? [];
                $php = $server->latestScan->php_config ?? [];
                $fpmEstimate = \App\Services\ConfigAudit\Checks\Php\FpmPoolSizing::estimate(
                    new \App\Services\ConfigAudit\ScanFacts($server->latestScan->system_config ?? [], $nginx, $apache, $php)
                );
                $certificateExpiry = [];
                foreach ([...($nginx['certificates'] ?? []), ...($apache['certificates'] ?? [])] as $certificate) {
                    $certificateExpiry[$certificate['path']] = $certificate['expires_at'] ?? null;
                }
                $siteRows = [];
                foreach (['Nginx' => $nginx, 'Apache' => $apache] as $serverLabel => $webConfig) {
                    foreach ($webConfig['vhosts'] ?? [] as $vhost) {
                        $siteRows[] = ['server' => $serverLabel] + $vhost;
                    }
                }
                $baselineHeaders = ['strict-transport-security' => 'HSTS', 'x-content-type-options' => 'nosniff', 'x-frame-options' => 'Frame'];
            @endphp

            <div class="row">
                <!-- Nginx Audit Card -->
                <div class="col-lg-6 mb-4">
                    <div class="card h-100 shadow-sm border">
                        <div class="card-header bg-white d-flex justify-content-between align-items-center">
                            <h5 class="card-title text-dark">
                                <i class="ri-global-line text-success"></i> Nginx Web Server Audit
                            </h5>
                            @if(!empty($nginx['installed']))
                                <span class="badge badge-soft-success">v{{ $nginx['version'] ?? 'Installed' }}</span>
                            @else
                                <span class="badge bg-light text-muted border">Not Installed</span>
                            @endif
                        </div>
                        <div class="card-body">
                            @if(!empty($nginx['installed']))
                                <div class="table-responsive">
                                    <table class="table table-sm align-middle fs-13 mb-0">
                                        <tbody>
                                            <tr>
                                                <td class="text-muted fw-semibold">Service Status</td>
                                                <td>
                                                    @if(!empty($nginx['active']))
                                                        <span class="badge badge-soft-success"><i class="ri-checkbox-circle-line"></i> Active (Running)</span>
                                                    @else
                                                        <span class="badge badge-soft-danger"><i class="ri-close-circle-line"></i> Inactive</span>
                                                    @endif
                                                </td>
                                            </tr>
                                            <tr>
                                                <td class="text-muted fw-semibold">Configuration Test (nginx -t)</td>
                                                <td>
                                                    @if(!empty($nginx['config_test_ok']))
                                                        <span class="text-success"><i class="ri-check-line fw-bold"></i> Syntax OK</span>
                                                    @elseif(array_key_exists('config_test_ok', $nginx) && $nginx['config_test_ok'] === null)
                                                        <span class="text-muted"><i class="ri-question-line"></i> Not verified (needs root)</span>
                                                    @else
                                                        <span class="text-danger"><i class="ri-alert-line"></i> Syntax Error Detected</span>
                                                    @endif
                                                </td>
                                            </tr>
                                            <tr>
                                                <td class="text-muted fw-semibold">Gzip Compression</td>
                                                <td>
                                                    @if(!empty($nginx['gzip_enabled']))
                                                        <span class="badge badge-soft-success">Enabled</span>
                                                    @else
                                                        <span class="badge badge-soft-danger">Disabled - Recommended: Enable</span>
                                                    @endif
                                                </td>
                                            </tr>
                                            <tr>
                                                <td class="text-muted fw-semibold">worker_processes</td>
                                                <td>
                                                    <code>{{ $nginx['worker_processes'] ?? 'unknown' }}</code>
                                                    @if(($nginx['worker_processes'] ?? '') === '1')
                                                        <span class="text-warning fs-11 ms-1">(Set to auto for multi-core)</span>
                                                    @endif
                                                </td>
                                            </tr>
                                            <tr>
                                                <td class="text-muted fw-semibold">worker_connections</td>
                                                <td>
                                                    <code>{{ $nginx['worker_connections'] ?? 512 }}</code>
                                                    @if(($nginx['worker_connections'] ?? 512) < 1024)
                                                        <span class="text-danger fs-11 ms-1">(Low, recommend min 2048)</span>
                                                    @endif
                                                </td>
                                            </tr>
                                            <tr>
                                                <td class="text-muted fw-semibold">keepalive_timeout</td>
                                                <td><code>{{ $nginx['keepalive_timeout'] ?? 65 }}s</code></td>
                                            </tr>
                                            <tr>
                                                <td class="text-muted fw-semibold">client_max_body_size</td>
                                                <td><code>{{ $nginx['client_max_body_size'] ?? '1M' }}</code></td>
                                            </tr>
                                            <tr>
                                                <td class="text-muted fw-semibold">FastCGI Buffers</td>
                                                <td>
                                                    @if(!empty($nginx['has_fastcgi_buffers']))
                                                        <span class="text-success">Configured</span>
                                                    @else
                                                        <span class="text-warning">Default (Can be optimized for PHP)</span>
                                                    @endif
                                                </td>
                                            </tr>
                                            @if(array_key_exists('full_config_read', $nginx))
                                                <tr>
                                                    <td class="text-muted fw-semibold">Full Configuration (nginx -T)</td>
                                                    <td>
                                                        @if($nginx['full_config_read'])
                                                            <span class="text-success"><i class="ri-check-line fw-bold"></i> {{ $nginx['config_files'] ?? 0 }} file(s), {{ count($nginx['vhosts'] ?? []) }} server block(s)</span>
                                                        @else
                                                            <span class="text-muted"><i class="ri-question-line"></i> Not readable (needs root)</span>
                                                        @endif
                                                    </td>
                                                </tr>
                                            @endif
                                            @if(!empty($nginx['full_config_read']))
                                                <tr>
                                                    <td class="text-muted fw-semibold">server_tokens</td>
                                                    <td>
                                                        <code>{{ $nginx['server_tokens'] ?? 'on' }}</code>
                                                        @if(($nginx['server_tokens'] ?? 'on') !== 'off')
                                                            <span class="text-warning fs-11 ms-1">(Version is disclosed)</span>
                                                        @endif
                                                    </td>
                                                </tr>
                                            @endif
                                        </tbody>
                                    </table>
                                </div>
                            @else
                                <div class="text-center py-4 text-muted">
                                    <i class="ri-information-line fs-24 mb-1 d-block"></i>
                                    Nginx web server is not installed or detected on this host.
                                </div>
                            @endif
                        </div>
                    </div>
                </div>

                <!-- Apache Audit Card -->
                <div class="col-lg-6 mb-4">
                    <div class="card h-100 shadow-sm border">
                        <div class="card-header bg-white d-flex justify-content-between align-items-center">
                            <h5 class="card-title text-dark">
                                <i class="ri-server-line text-danger"></i> Apache / httpd Audit
                            </h5>
                            @if(!empty($apache['installed']))
                                <span class="badge badge-soft-danger">{{ $apache['version'] ?? 'Installed' }}</span>
                            @else
                                <span class="badge bg-light text-muted border">Not Installed</span>
                            @endif
                        </div>
                        <div class="card-body">
                            @if(!empty($apache['installed']))
                                <div class="table-responsive">
                                    <table class="table table-sm align-middle fs-13 mb-0">
                                        <tbody>
                                            <tr>
                                                <td class="text-muted fw-semibold">Service Status</td>
                                                <td>
                                                    @if(!empty($apache['active']))
                                                        <span class="badge badge-soft-success"><i class="ri-checkbox-circle-line"></i> Active</span>
                                                    @else
                                                        <span class="badge badge-soft-danger"><i class="ri-close-circle-line"></i> Inactive</span>
                                                    @endif
                                                </td>
                                            </tr>
                                            <tr>
                                                <td class="text-muted fw-semibold">MPM Mode</td>
                                                <td>
                                                    @if(($apache['mpm_mode'] ?? '') === 'event')
                                                        <span class="badge badge-soft-success">mpm_event (Fast &amp; Memory Efficient)</span>
                                                    @elseif(($apache['mpm_mode'] ?? '') === 'prefork')
                                                        <span class="badge badge-soft-danger">mpm_prefork (Heavy RAM Usage)</span>
                                                    @else
                                                        <span class="badge bg-light text-dark">{{ $apache['mpm_mode'] ?? 'Unknown' }}</span>
                                                    @endif
                                                </td>
                                            </tr>
                                            <tr>
                                                <td class="text-muted fw-semibold">Gzip Module (mod_deflate)</td>
                                                <td>
                                                    @if(!empty($apache['mod_deflate']))
                                                        <span class="text-success"><i class="ri-checkbox-circle-fill"></i> Enabled</span>
                                                    @else
                                                        <span class="text-danger"><i class="ri-close-circle-fill"></i> Disabled</span>
                                                    @endif
                                                </td>
                                            </tr>
                                            <tr>
                                                <td class="text-muted fw-semibold">mod_rewrite Module</td>
                                                <td>
                                                    @if(!empty($apache['mod_rewrite']))
                                                        <span class="text-success"><i class="ri-checkbox-circle-fill"></i> Enabled</span>
                                                    @else
                                                        <span class="text-warning">Disabled</span>
                                                    @endif
                                                </td>
                                            </tr>
                                            <tr>
                                                <td class="text-muted fw-semibold">KeepAlive</td>
                                                <td>{{ !empty($apache['keep_alive']) ? 'On' : 'Off' }}</td>
                                            </tr>
                                            @if(array_key_exists('full_config_read', $apache))
                                                <tr>
                                                    <td class="text-muted fw-semibold">Full Configuration</td>
                                                    <td>
                                                        @if($apache['full_config_read'])
                                                            <span class="text-success"><i class="ri-check-line fw-bold"></i> {{ $apache['config_files'] ?? 0 }} file(s), {{ count($apache['vhosts'] ?? []) }} virtual host(s)</span>
                                                        @else
                                                            <span class="text-muted"><i class="ri-question-line"></i> Not readable (needs root)</span>
                                                        @endif
                                                    </td>
                                                </tr>
                                            @endif
                                            @if(!empty($apache['full_config_read']))
                                                <tr>
                                                    <td class="text-muted fw-semibold">ServerTokens / ServerSignature</td>
                                                    <td><code>{{ ucfirst($apache['server_tokens'] ?? 'full') }}</code> / <code>{{ ucfirst($apache['server_signature'] ?? 'off') }}</code></td>
                                                </tr>
                                                <tr>
                                                    <td class="text-muted fw-semibold">TraceEnable</td>
                                                    <td><code>{{ ucfirst($apache['trace_enable'] ?? 'on') }}</code></td>
                                                </tr>
                                                <tr>
                                                    <td class="text-muted fw-semibold">Timeout</td>
                                                    <td><code>{{ $apache['timeout'] ?? 60 }}s</code></td>
                                                </tr>
                                            @endif
                                        </tbody>
                                    </table>
                                </div>
                            @else
                                <div class="text-center py-4 text-muted">
                                    <i class="ri-information-line fs-24 mb-1 d-block"></i>
                                    Apache / httpd server is not installed or detected on this host.
                                </div>
                            @endif
                        </div>
                    </div>
                </div>

                <!-- PHP & PHP-FPM Card -->
                <div class="col-12">
                    <div class="card shadow-sm border">
                        <div class="card-header bg-white d-flex justify-content-between align-items-center">
                            <h5 class="card-title text-dark">
                                <i class="ri-code-s-slash-line text-primary"></i> PHP Environment &amp; Runtime Engine
                            </h5>
                            <span class="badge badge-soft-primary">PHP {{ $php['version'] ?? 'N/A' }}</span>
                        </div>
                        <div class="card-body">
                            <div class="row g-3">
                                <div class="col-md-3">
                                    <div class="p-3 border rounded bg-light text-center">
                                        <div class="fs-11 text-muted text-uppercase mb-1">Zend OPcache</div>
                                        <div class="fs-15 fw-bold {{ !empty($php['opcache_enabled']) ? 'text-success' : 'text-danger' }}">
                                            @if(!empty($php['opcache_enabled']))
                                                <i class="ri-checkbox-circle-fill"></i> Enabled (Fast)
                                            @else
                                                <i class="ri-close-circle-fill"></i> Disabled (Action Required)
                                            @endif
                                        </div>
                                    </div>
                                </div>
                                <div class="col-md-3">
                                    <div class="p-3 border rounded bg-light text-center">
                                        <div class="fs-11 text-muted text-uppercase mb-1">memory_limit</div>
                                        <div class="fs-15 fw-bold text-dark font-monospace">
                                            {{ $php['memory_limit'] ?? '128M' }}
                                        </div>
                                    </div>
                                </div>
                                <div class="col-md-3">
                                    <div class="p-3 border rounded bg-light text-center">
                                        <div class="fs-11 text-muted text-uppercase mb-1">max_execution_time</div>
                                        <div class="fs-15 fw-bold text-dark font-monospace">
                                            {{ $php['max_execution_time'] ?? '30' }}s
                                        </div>
                                    </div>
                                </div>
                                <div class="col-md-3">
                                    <div class="p-3 border rounded bg-light text-center">
                                        <div class="fs-11 text-muted text-uppercase mb-1">PHP-FPM Service</div>
                                        <div class="fs-15 fw-bold {{ !empty($php['fpm_active']) ? 'text-success' : 'text-muted' }}">
                                            {{ !empty($php['fpm_active']) ? 'Running' : 'Standby / N/A' }}
                                        </div>
                                    </div>
                                </div>
                            </div>

                            @if(!empty($php['ini']))
                                <div class="mt-3 fs-12 text-muted">
                                    Settings read from
                                    <strong>{{ ($php['ini_source'] ?? 'fpm') === 'cli' ? 'PHP CLI (no PHP-FPM found; the web SAPI may differ)' : 'PHP-FPM php.ini' }}</strong>:
                                    @foreach(['expose_php', 'display_errors', 'allow_url_include', 'opcache.memory_consumption', 'opcache.max_accelerated_files', 'upload_max_filesize', 'post_max_size'] as $iniKey)
                                        @if(array_key_exists($iniKey, $php['ini']))
                                            <code class="ms-2">{{ $iniKey }}={{ $php['ini'][$iniKey] === '' ? 'Off' : $php['ini'][$iniKey] }}</code>
                                        @endif
                                    @endforeach
                                </div>
                            @endif

                            @if(is_array($php['fpm'] ?? null))
                                <h6 class="fs-13 fw-semibold mt-4 mb-2">PHP-FPM Pools</h6>
                                @if(is_array($php['fpm']['pools'] ?? null))
                                    <div class="table-responsive">
                                        <table class="table table-sm align-middle fs-13 mb-2">
                                            <thead class="table-light">
                                                <tr>
                                                    <th>Pool</th>
                                                    <th>Process Manager</th>
                                                    <th>pm.max_children</th>
                                                    <th>pm.max_requests</th>
                                                    <th>Listen</th>
                                                </tr>
                                            </thead>
                                            <tbody>
                                                @foreach($php['fpm']['pools'] as $pool)
                                                    <tr>
                                                        <td class="fw-semibold">{{ $pool['name'] ?? '-' }}</td>
                                                        <td><code>{{ $pool['pm'] ?? 'dynamic' }}</code></td>
                                                        <td><code>{{ $pool['pm.max_children'] ?? '-' }}</code></td>
                                                        <td>
                                                            <code>{{ $pool['pm.max_requests'] ?? '0' }}</code>
                                                            @if((int) ($pool['pm.max_requests'] ?? 0) === 0)
                                                                <span class="text-warning fs-11 ms-1">(never recycled)</span>
                                                            @endif
                                                        </td>
                                                        <td class="font-monospace fs-12 text-muted">{{ $pool['listen'] ?? '-' }}</td>
                                                    </tr>
                                                @endforeach
                                            </tbody>
                                        </table>
                                    </div>
                                    @if($fpmEstimate)
                                        <div class="fs-12 text-muted">
                                            <i class="ri-calculator-line"></i>
                                            Worker memory: <strong>~{{ $fpmEstimate['worker_mb'] }} MB</strong>{{ $fpmEstimate['measured'] ? ' (measured)' : ' (assumed, no worker running)' }}
                                            &middot; RAM available for PHP: <strong>~{{ $fpmEstimate['available_mb'] }} MB</strong>
                                            &middot; Configured total: <strong>{{ $fpmEstimate['total_max_children'] }}</strong> workers (~{{ $fpmEstimate['peak_mb'] }} MB at full load)
                                            &middot; Recommended total: <strong>{{ $fpmEstimate['recommended'] }}</strong> workers
                                            @if($fpmEstimate['saturation_events'] > 0)
                                                &middot; <span class="text-danger">pm.max_children reached {{ $fpmEstimate['saturation_events'] }}x in the log</span>
                                            @endif
                                        </div>
                                    @endif
                                @else
                                    <div class="fs-12 text-muted"><i class="ri-question-line"></i> Pool configuration could not be read (php-fpm -tt needs root access).</div>
                                @endif
                            @endif
                        </div>
                    </div>
                </div>

                @if($siteRows !== [])
                    <!-- Virtual Hosts & TLS Card -->
                    <div class="col-12 mt-4">
                        <div class="card shadow-sm border">
                            <div class="card-header bg-white">
                                <h5 class="card-title text-dark mb-0">
                                    <i class="ri-lock-line text-warning"></i> Sites, HTTPS &amp; Security Headers
                                </h5>
                            </div>
                            <div class="card-body p-0">
                                <div class="table-responsive">
                                    <table class="table table-sm table-hover align-middle fs-13 mb-0">
                                        <thead class="table-light">
                                            <tr>
                                                <th class="ps-3">Site</th>
                                                <th>Server</th>
                                                <th>Ports</th>
                                                <th>HTTPS</th>
                                                <th>TLS Protocols</th>
                                                <th>Headers</th>
                                                <th>Certificate</th>
                                            </tr>
                                        </thead>
                                        <tbody>
                                            @foreach($siteRows as $site)
                                                @php
                                                    $siteNames = array_values(array_filter($site['names'] ?? [], fn ($name) => $name !== '_' && $name !== ''));
                                                    $siteCertificate = $site['certificates'][0] ?? null;
                                                    $siteExpiry = $siteCertificate ? ($certificateExpiry[$siteCertificate] ?? null) : null;
                                                    $siteDaysLeft = $siteExpiry ? (int) floor(now()->diffInDays(\Carbon\Carbon::parse($siteExpiry), false)) : null;
                                                @endphp
                                                <tr>
                                                    <td class="ps-3">
                                                        <div class="fw-semibold">{{ $siteNames[0] ?? 'default server' }}</div>
                                                        @if(count($siteNames) > 1)
                                                            <div class="text-muted fs-11">+ {{ implode(', ', array_slice($siteNames, 1, 3)) }}{{ count($siteNames) > 4 ? ' ...' : '' }}</div>
                                                        @endif
                                                        <div class="text-muted fs-11 font-monospace">{{ $site['file'] ?? '' }}</div>
                                                    </td>
                                                    <td>{{ $site['server'] }}</td>
                                                    <td><code>{{ implode(', ', $site['ports'] ?? []) }}</code></td>
                                                    <td>
                                                        @if(!empty($site['ssl']))
                                                            <span class="badge badge-soft-success"><i class="ri-lock-line"></i> TLS{{ !empty($site['http2']) ? ' + HTTP/2' : '' }}</span>
                                                        @elseif(!empty($site['redirects_to_https']))
                                                            <span class="badge badge-soft-info"><i class="ri-arrow-right-line"></i> Redirects to HTTPS</span>
                                                        @else
                                                            <span class="badge badge-soft-danger"><i class="ri-lock-unlock-line"></i> Plain HTTP</span>
                                                        @endif
                                                    </td>
                                                    <td>
                                                        @if(empty($site['ssl']))
                                                            <span class="text-muted">-</span>
                                                        @elseif(!empty($site['weak_tls_protocols']))
                                                            <span class="text-danger">{{ implode(', ', $site['weak_tls_protocols']) }} allowed</span>
                                                        @elseif(($site['tls_protocols'] ?? null) === null)
                                                            <span class="text-muted">OS default</span>
                                                        @else
                                                            <span class="text-success">{{ implode(', ', $site['tls_protocols']) }}</span>
                                                        @endif
                                                    </td>
                                                    <td>
                                                        @foreach($baselineHeaders as $headerName => $headerLabel)
                                                            @continue($headerName === 'strict-transport-security' && empty($site['ssl']))
                                                            <span class="badge {{ in_array($headerName, $site['headers'] ?? [], true) ? 'badge-soft-success' : 'bg-light text-muted border' }}">{{ $headerLabel }}</span>
                                                        @endforeach
                                                    </td>
                                                    <td>
                                                        @if($siteDaysLeft === null)
                                                            <span class="text-muted">{{ $siteCertificate ? 'Not readable' : '-' }}</span>
                                                        @elseif($siteDaysLeft < 0)
                                                            <span class="badge badge-soft-danger">Expired</span>
                                                        @else
                                                            <span class="{{ $siteDaysLeft < 14 ? 'text-danger' : ($siteDaysLeft < 30 ? 'text-warning' : 'text-success') }}">
                                                                {{ $siteDaysLeft }} days left
                                                            </span>
                                                        @endif
                                                    </td>
                                                </tr>
                                            @endforeach
                                        </tbody>
                                    </table>
                                </div>
                            </div>
                        </div>
                    </div>
                @endif
            </div>
        </div>

        <!-- ========================================== -->
        <!-- TAB 3: SECURITY & SSH HARDENING -->
        <!-- ========================================== -->
        <div class="tab-pane" id="tab-security" role="tabpanel">
            @php
                $ssh = $server->latestScan->ssh_config ?? [];
                $sec = $server->latestScan->security_config ?? [];
            @endphp

            <div class="row">
                <!-- SSH Configuration Checklist -->
                <div class="col-lg-6 mb-4">
                    <div class="card h-100 shadow-sm border">
                        <div class="card-header bg-white">
                            <h5 class="card-title text-dark">
                                <i class="ri-shield-keyhole-line text-warning"></i> SSH Daemon Audit (/etc/ssh/sshd_config)
                            </h5>
                        </div>
                        <div class="card-body">
                            <ul class="list-group list-group-flush fs-13">
                                <li class="list-group-item d-flex justify-content-between align-items-center px-0">
                                    <div>
                                        <div class="fw-semibold text-dark">Default Port 22</div>
                                        <small class="text-muted">Port 22 is continuously scanned by automated botnets.</small>
                                    </div>
                                    <div>
                                        @if(($ssh['port'] ?? 22) == 22)
                                            <span class="badge badge-soft-warning">Port 22 (Default)</span>
                                        @else
                                            <span class="badge badge-soft-success">Custom Port ({{ $ssh['port'] }})</span>
                                        @endif
                                    </div>
                                </li>
                                <li class="list-group-item d-flex justify-content-between align-items-center px-0">
                                    <div>
                                        <div class="fw-semibold text-dark">PermitRootLogin</div>
                                        <small class="text-muted">Allowing direct root login invites password dictionary attacks.</small>
                                    </div>
                                    <div>
                                        @if(($ssh['permit_root_login'] ?? 'yes') === 'yes')
                                            <span class="badge badge-soft-danger">yes (High Risk)</span>
                                        @else
                                            <span class="badge badge-soft-success">{{ $ssh['permit_root_login'] ?? 'no' }} (Secure)</span>
                                        @endif
                                    </div>
                                </li>
                                <li class="list-group-item d-flex justify-content-between align-items-center px-0">
                                    <div>
                                        <div class="fw-semibold text-dark">PasswordAuthentication</div>
                                        <small class="text-muted">Allowing password logins exposes SSH to brute-force.</small>
                                    </div>
                                    <div>
                                        @if(($ssh['password_authentication'] ?? 'yes') === 'yes')
                                            <span class="badge badge-soft-danger">yes (Brute-Force Risk)</span>
                                        @else
                                            <span class="badge badge-soft-success">no (Key Only / Secure)</span>
                                        @endif
                                    </div>
                                </li>
                            </ul>
                        </div>
                    </div>
                </div>

                <!-- Firewall & Fail2ban -->
                <div class="col-lg-6 mb-4">
                    <div class="card h-100 shadow-sm border">
                        <div class="card-header bg-white">
                            <h5 class="card-title text-dark">
                                <i class="ri-fire-line text-danger"></i> Firewall &amp; Intrusion Prevention
                            </h5>
                        </div>
                        <div class="card-body">
                            <ul class="list-group list-group-flush fs-13">
                                <li class="list-group-item d-flex justify-content-between align-items-center px-0">
                                    <div>
                                        <div class="fw-semibold text-dark">Firewall Status (UFW / Firewalld)</div>
                                        <small class="text-muted">Blocks unauthorized public network ports.</small>
                                    </div>
                                    <div>
                                        @if(!empty($sec['firewall_active']))
                                            <span class="badge badge-soft-success"><i class="ri-checkbox-circle-line"></i> {{ $sec['firewall_type'] }} Active</span>
                                        @else
                                            <span class="badge badge-soft-danger"><i class="ri-close-circle-line"></i> Firewall Inactive</span>
                                        @endif
                                    </div>
                                </li>
                                <li class="list-group-item d-flex justify-content-between align-items-center px-0">
                                    <div>
                                        <div class="fw-semibold text-dark">Fail2ban Service</div>
                                        <small class="text-muted">Automatically bans attacker IPs after repeated failed logins.</small>
                                    </div>
                                    <div>
                                        @if(!empty($sec['fail2ban_active']))
                                            <span class="badge badge-soft-success"><i class="ri-checkbox-circle-line"></i> Active</span>
                                        @else
                                            <span class="badge badge-soft-danger"><i class="ri-close-circle-line"></i> Inactive</span>
                                        @endif
                                    </div>
                                </li>
                                <li class="list-group-item d-flex justify-content-between align-items-center px-0">
                                    <div>
                                        <div class="fw-semibold text-dark">Pending Security Updates</div>
                                        <small class="text-muted">Unapplied security patches from upstream package repositories.</small>
                                    </div>
                                    <div>
                                        @if(($sec['pending_security_updates'] ?? 0) > 0)
                                            <span class="badge badge-soft-danger">{{ $sec['pending_security_updates'] }} Packages Pending</span>
                                        @else
                                            <span class="badge badge-soft-success">System Up-to-Date</span>
                                        @endif
                                    </div>
                                </li>
                            </ul>
                        </div>
                    </div>
                </div>

                <!-- Open Listening Ports -->
                <div class="col-12">
                    <div class="card shadow-sm border">
                        <div class="card-header bg-white">
                            <h5 class="card-title text-dark">
                                <i class="ri-radar-line text-info"></i> Open Network Listening Ports
                            </h5>
                        </div>
                        <div class="card-body p-0">
                            <div class="terminal-box m-3 fs-11">
                                <pre class="mb-0 text-white-50">{{ $sec['open_ports_summary'] ?? 'No network port data available.' }}</pre>
                            </div>
                        </div>
                    </div>
                </div>
            </div>
        </div>

        <!-- ========================================== -->
        <!-- TAB 4: LOG READING & ANALYSIS -->
        <!-- ========================================== -->
        <div class="tab-pane" id="tab-logs" role="tabpanel">
            <div class="card shadow-sm border">
                <div class="card-header bg-white">
                    <h5 class="card-title text-dark">
                        <i class="ri-file-list-3-line text-primary"></i> Real-Time Server Log Analysis Results
                    </h5>
                    <p class="text-muted fs-12 mb-0">The engine inspects and parses Nginx access logs, 502/500 error logs, SSH auth brute-force logs, and kernel messages.</p>
                </div>
                <div class="card-body">
                    <!-- Log Subtabs -->
                    <ul class="nav nav-pills mb-3" role="tablist">
                        @foreach($server->logs as $index => $log)
                            <li class="nav-item">
                                <a class="nav-link {{ $index === 0 ? 'active' : '' }} fs-12 py-1 px-3 fw-medium" data-bs-toggle="pill" href="#log-tab-{{ $log->id }}">
                                    @if(str_contains($log->log_type, 'access'))
                                        <i class="ri-exchange-line text-success"></i>
                                    @elseif(str_contains($log->log_type, 'error'))
                                        <i class="ri-error-warning-line text-danger"></i>
                                    @elseif($log->log_type === 'auth')
                                        <i class="ri-shield-user-line text-warning"></i>
                                    @else
                                        <i class="ri-hard-drive-2-line text-info"></i>
                                    @endif
                                    {{ strtoupper(str_replace('_', ' ', $log->log_type)) }}
                                </a>
                            </li>
                        @endforeach
                    </ul>

                    <div class="tab-content">
                        @forelse($server->logs as $index => $log)
                            <div class="tab-pane {{ $index === 0 ? 'active' : '' }}" id="log-tab-{{ $log->id }}">
                                <!-- Summary Cards for this log -->
                                <div class="row g-2 mb-3">
                                    <div class="col-md-12">
                                        <div class="p-2 border rounded bg-light d-flex justify-content-between align-items-center">
                                            <span class="fs-12 text-muted font-monospace"><i class="ri-folder-open-line"></i> {{ $log->file_path }}</span>
                                            <span class="badge bg-white text-dark border fs-11">Updated: {{ $log->updated_at->diffForHumans() }}</span>
                                        </div>
                                    </div>

                                    @if(!empty($log->summary['status_distribution']))
                                        <div class="col-md-3">
                                            <div class="p-2 border rounded text-center bg-light">
                                                <small class="text-muted text-uppercase fs-10">HTTP 2xx (Success)</small>
                                                <div class="fs-16 fw-bold text-success">{{ $log->summary['status_distribution']['2xx'] ?? 0 }}</div>
                                            </div>
                                        </div>
                                        <div class="col-md-3">
                                            <div class="p-2 border rounded text-center bg-light">
                                                <small class="text-muted text-uppercase fs-10">HTTP 3xx (Redirect)</small>
                                                <div class="fs-16 fw-bold text-info">{{ $log->summary['status_distribution']['3xx'] ?? 0 }}</div>
                                            </div>
                                        </div>
                                        <div class="col-md-3">
                                            <div class="p-2 border rounded text-center bg-light">
                                                <small class="text-muted text-uppercase fs-10">HTTP 4xx (Client Error)</small>
                                                <div class="fs-16 fw-bold text-warning">{{ $log->summary['status_distribution']['4xx'] ?? 0 }}</div>
                                            </div>
                                        </div>
                                        <div class="col-md-3">
                                            <div class="p-2 border rounded text-center bg-light">
                                                <small class="text-muted text-uppercase fs-10">HTTP 5xx (Server Error)</small>
                                                <div class="fs-16 fw-bold text-danger">{{ $log->summary['status_distribution']['5xx'] ?? 0 }}</div>
                                            </div>
                                        </div>
                                    @endif

                                    @if(!empty($log->summary['bad_gateway_errors']))
                                        <div class="col-md-6">
                                            <div class="p-2 border rounded bg-danger-subtle text-danger fs-12">
                                                <i class="ri-alarm-warning-fill me-1"></i> <strong>{{ $log->summary['bad_gateway_errors'] }}x 502 Bad Gateway events recorded</strong> in error log.
                                            </div>
                                        </div>
                                    @endif

                                    @if(!empty($log->summary['total_failed_logins']))
                                        <div class="col-md-12">
                                            <div class="p-2 border rounded bg-warning-subtle text-dark fs-12">
                                                <i class="ri-shield-alert-fill text-danger me-1"></i> <strong>{{ $log->summary['total_failed_logins'] }}x Failed SSH Logins Detected</strong>. 
                                                Top Attacker IPs:
                                                @foreach(($log->summary['top_attacker_ips'] ?? []) as $ip => $cnt)
                                                    <code class="text-dark bg-white px-1 border rounded">{{ $ip }} ({{ $cnt }}x)</code>
                                                @endforeach
                                            </div>
                                        </div>
                                    @endif
                                </div>

                                <!-- Parsed Issues Alert -->
                                @if(!empty($log->parsed_issues))
                                    @foreach($log->parsed_issues as $issue)
                                        <div class="alert alert-{{ $issue['level'] === 'critical' ? 'danger' : 'warning' }} py-2 px-3 fs-12 mb-3">
                                            <i class="ri-alert-fill me-1"></i> {{ $issue['message'] }}
                                        </div>
                                    @endforeach
                                @endif

                                <!-- Raw Tail Log Box: root-only log text, so not for read-only accounts -->
                                @can('manage-servers')
                                <div>
                                    <div class="d-flex justify-content-between align-items-center mb-1">
                                        <span class="fs-11 fw-semibold text-muted text-uppercase"><i class="ri-file-text-line"></i> Raw Log Tail Output:</span>
                                        <button class="btn btn-sm btn-light border py-0 px-2 fs-11" data-copy="{{ $log->raw_tail }}" onclick="copyToClipboard(this.dataset.copy, this)">
                                            <i class="ri-file-copy-line"></i> Copy Log
                                        </button>
                                    </div>
                                    <div class="terminal-box" style="max-height: 380px;">
                                        <pre class="mb-0 text-light fs-11" style="white-space: pre-wrap;">{{ $log->raw_tail ?: '(Log is empty or no messages have been recorded yet)' }}</pre>
                                    </div>
                                </div>
                                @else
                                <p class="text-muted fs-12 mb-0"><i class="ri-lock-line me-1"></i> The raw log text is shown to operators and admins only.</p>
                                @endcan
                            </div>
                        @empty
                            <div class="text-center py-4 text-muted">
                                <i class="ri-file-list-3-line fs-28 d-block mb-1"></i>
                                No logs read yet. Click <strong>"Scan Server Now"</strong> at the top right to fetch and parse logs.
                            </div>
                        @endforelse
                    </div>
                </div>
            </div>
        </div>

        <!-- ========================================== -->
        <!-- TAB: RECOMMENDATION HISTORY -->
        <!-- ========================================== -->
        <div class="tab-pane" id="tab-history" role="tabpanel">
            <div class="card shadow-sm border">
                <div class="card-header bg-white">
                    <h5 class="card-title text-dark mb-1"><i class="ri-history-line text-primary"></i> Recommendation History</h5>
                    <p class="text-muted fs-12 mb-0">Findings that were marked fixed, accepted as an exception, reopened, or no longer detected by a scan (newest first, last 200).</p>
                </div>
                <div class="card-body p-0">
                    @if($server->recommendationEvents->isEmpty())
                        <div class="p-5 text-center text-muted">
                            <i class="ri-history-line fs-36 d-block mb-2"></i>
                            <h6 class="fw-bold">No history yet</h6>
                            <p class="fs-12 mb-0">Entries appear when a recommendation is marked fixed, accepted as an exception, reopened, or disappears after a scan.</p>
                        </div>
                    @else
                        <div class="table-responsive">
                            <table class="table table-nowrap align-middle mb-0">
                                <thead class="table-light">
                                    <tr>
                                        <th class="fs-12">When</th>
                                        <th class="fs-12">Event</th>
                                        <th class="fs-12">Recommendation</th>
                                        <th class="fs-12">By</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    @foreach($server->recommendationEvents as $event)
                                        <tr>
                                            <td class="fs-12">
                                                {{ $event->created_at->format('Y-m-d H:i') }}
                                                <div class="text-muted">{{ $event->created_at->diffForHumans() }}</div>
                                            </td>
                                            <td>
                                                @switch($event->event)
                                                    @case(\App\Models\RecommendationEvent::Resolved)
                                                        <span class="badge badge-soft-success"><i class="ri-checkbox-circle-line"></i> Marked fixed</span>
                                                        @break
                                                    @case(\App\Models\RecommendationEvent::Accepted)
                                                        <span class="badge badge-soft-secondary"><i class="ri-shield-check-line"></i> Accepted as exception</span>
                                                        @break
                                                    @case(\App\Models\RecommendationEvent::Reopened)
                                                        <span class="badge badge-soft-warning"><i class="ri-arrow-go-back-line"></i> Reopened</span>
                                                        @break
                                                    @case(\App\Models\RecommendationEvent::Redetected)
                                                        <span class="badge badge-soft-danger" title="It was marked fixed, but the next scan still found the issue."><i class="ri-error-warning-line"></i> Still detected, reopened</span>
                                                        @break
                                                    @case(\App\Models\RecommendationEvent::ExceptionExpired)
                                                        <span class="badge badge-soft-warning" title="The review date of the accepted exception has passed."><i class="ri-calendar-event-line"></i> Exception review due, reopened</span>
                                                        @break
                                                    @default
                                                        <span class="badge badge-soft-info" title="The last scan no longer found this issue. Usually it was fixed; it can also mean the scan could not check it (no root access).">
                                                            <i class="ri-search-eye-line"></i> No longer detected
                                                        </span>
                                                @endswitch
                                            </td>
                                            <td class="text-wrap">
                                                <span class="fw-semibold text-dark fs-13">{{ $event->title }}</span>
                                                <div class="fs-11 text-uppercase text-muted">{{ $event->category }}@if($event->severity) &middot; {{ $event->severity }}@endif</div>
                                                @if($event->note)
                                                    <div class="fs-12 text-muted mt-1"><i class="ri-chat-quote-line"></i> {{ $event->note }}</div>
                                                @endif
                                            </td>
                                            <td class="fs-12">{{ $event->user_name ?? 'Scan' }}</td>
                                        </tr>
                                    @endforeach
                                </tbody>
                            </table>
                        </div>
                    @endif
                </div>
            </div>
        </div>

        <!-- ========================================== -->
        <!-- TAB 5: SSH TERMINAL CONSOLE -->
        <!-- ========================================== -->
        @can('use-terminal')
        <div class="tab-pane" id="tab-terminal" role="tabpanel">
            <div class="card shadow-sm border">
                <div class="card-header bg-white">
                    <div class="d-flex justify-content-between align-items-center">
                        <div>
                            <h5 class="card-title text-dark">
                                <i class="ri-terminal-box-line text-primary"></i> Interactive SSH Terminal Console
                            </h5>
                            <p class="text-muted fs-12 mb-0">Execute diagnostic and monitoring bash commands directly on <code>{{ $server->ip_address }}</code>.</p>
                        </div>
                    </div>
                </div>
                <div class="card-body">
                    <!-- Preset Quick Action Buttons -->
                    <div class="mb-3 d-flex flex-wrap gap-2">
                        <span class="fs-12 text-muted align-self-center me-1">Quick Command:</span>
                        <button class="btn btn-sm btn-light border" onclick="runPreset('top -bn1 | head -n 15')">
                            <code>top (CPU/RAM)</code>
                        </button>
                        <button class="btn btn-sm btn-light border" onclick="runPreset('free -m')">
                            <code>free -m</code>
                        </button>
                        <button class="btn btn-sm btn-light border" onclick="runPreset('df -h')">
                            <code>df -h</code>
                        </button>
                        <button class="btn btn-sm btn-light border" onclick="runPreset('nginx -t')">
                            <code>nginx -t</code>
                        </button>
                        <button class="btn btn-sm btn-light border" onclick="runPreset('systemctl status php*-fpm --no-pager | head -n 15')">
                            <code>status php-fpm</code>
                        </button>
                        <button class="btn btn-sm btn-light border" onclick="runPreset('ufw status verbose')">
                            <code>ufw status</code>
                        </button>
                    </div>

                    <!-- Command Input Bar -->
                    <form id="terminalForm" onsubmit="executeTerminalCommand(event)" class="mb-3">
                        <div class="input-group">
                            <span class="input-group-text bg-dark text-success font-monospace fs-13">{{ $server->ssh_username }}@server:~$</span>
                            <input type="text" id="terminalInput" class="form-control font-monospace fs-13" placeholder="Type bash command, e.g.: uptime, cat /etc/hosts..." required>
                            <button type="submit" class="btn btn-primary px-3" id="btnRunCommand">
                                <i class="ri-play-fill align-middle"></i> Run Command
                            </button>
                        </div>
                    </form>

                    <!-- Terminal Output Window -->
                    <div class="terminal-box" id="terminalOutput" style="min-height: 250px; max-height: 450px;">
                        <span class="text-muted"># SSH session ready. Type a command above or click one of the diagnostic presets.</span>
                    </div>
                </div>
            </div>
        </div>
        @endcan
    </div>
</div>
@endsection

@push('scripts')
@if($server->isScanInProgress() && ! session('scan_watch'))
<script>
    // Background scan running: keep the progress dialog open (also after a refresh) until it finishes.
    document.addEventListener('DOMContentLoaded', () => watchScan(
        @json(route('servers.scan-status', $server)),
        @json($server->name),
        @json(auth()->user()->can('manage-servers') ? route('servers.scan.cancel', $server) : null)
    ));
</script>
@endif
<script>
    // Test SSH Connection via Ajax
    function runTestConnection() {
        const btn = document.getElementById('btnTestConn');
        btn.innerHTML = '<span class="spinner-border spinner-border-sm me-1"></span> Testing...';
        btn.disabled = true;

        fetch('{{ route("servers.test-connection", $server) }}', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'X-CSRF-TOKEN': document.querySelector('meta[name="csrf-token"]').content,
                'Accept': 'application/json'
            }
        })
        .then(res => res.json())
        .then(data => {
            btn.innerHTML = '<i class="ri-wifi-line align-middle me-1"></i> Test SSH';
            btn.disabled = false;
            if (data.success) {
                alert('✓ SSH CONNECTION SUCCESSFUL:\n' + data.message + '\nOS: ' + data.os + '\nUptime: ' + data.uptime);
            } else {
                alert('✗ SSH CONNECTION FAILED:\n' + data.message);
            }
        })
        .catch(err => {
            btn.innerHTML = '<i class="ri-wifi-line align-middle me-1"></i> Test SSH';
            btn.disabled = false;
            alert('Network error: ' + err.message);
        });
    }

    // Terminal runner. Everything shown here (command, output, error) is treated as text:
    // error messages can contain server settings typed by other users.
    function escapeTerminalText(value) {
        return String(value ?? '').replace(/[&<>"']/g, (char) => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[char]));
    }

    function runPreset(cmd) {
        document.getElementById('terminalInput').value = cmd;
        executeTerminalCommand();
    }

    function executeTerminalCommand(e) {
        if (e) e.preventDefault();
        const cmdInput = document.getElementById('terminalInput');
        const output = document.getElementById('terminalOutput');
        const btn = document.getElementById('btnRunCommand');
        const cmd = cmdInput.value.trim();

        if (!cmd) return;

        btn.disabled = true;
        btn.innerHTML = '<span class="spinner-border spinner-border-sm"></span>';
        output.innerHTML += `\n\n<span class="text-warning">$ ${escapeTerminalText(cmd)}</span>\n<span class="text-muted">Executing...</span>`;
        output.scrollTop = output.scrollHeight;

        fetch('{{ route("servers.terminal", $server) }}', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'X-CSRF-TOKEN': document.querySelector('meta[name="csrf-token"]').content,
                'Accept': 'application/json'
            },
            body: JSON.stringify({ command: cmd })
        })
        .then(res => res.json())
        .then(data => {
            btn.disabled = false;
            btn.innerHTML = '<i class="ri-play-fill align-middle"></i> Run Command';
            if (data.success) {
                output.innerHTML = output.innerHTML.replace('<span class="text-muted">Executing...</span>', `<span class="text-light">${escapeTerminalText(data.output)}</span>`);
            } else {
                output.innerHTML = output.innerHTML.replace('<span class="text-muted">Executing...</span>', `<span class="text-danger">Error: ${escapeTerminalText(data.error ?? data.message)}</span>`);
            }
            output.scrollTop = output.scrollHeight;
        })
        .catch(err => {
            btn.disabled = false;
            btn.innerHTML = '<i class="ri-play-fill align-middle"></i> Run Command';
            output.innerHTML = output.innerHTML.replace('<span class="text-muted">Executing...</span>', `<span class="text-danger">Failed to connect to backend: ${escapeTerminalText(err.message)}</span>`);
            output.scrollTop = output.scrollHeight;
        });
    }
</script>
@endpush
