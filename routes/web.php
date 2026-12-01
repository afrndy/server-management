<?php

use App\Http\Controllers\AccountSecurityController;
use App\Http\Controllers\AuditLogController;
use App\Http\Controllers\AuthController;
use App\Http\Controllers\DashboardController;
use App\Http\Controllers\RecommendationController;
use App\Http\Controllers\ReportController;
use App\Http\Controllers\ScanActivityController;
use App\Http\Controllers\ServerController;
use App\Http\Controllers\ServerScoreController;
use App\Http\Controllers\TwoFactorChallengeController;
use App\Http\Controllers\UserController;
use App\Http\Middleware\EnsureAdminHasTwoFactor;
use Illuminate\Support\Facades\Route;

// Authentication Routes
Route::get('login', [AuthController::class, 'showLoginForm'])->name('login');
Route::post('login', [AuthController::class, 'login'])->middleware('throttle:login');
Route::post('logout', [AuthController::class, 'logout'])->name('logout');

// Second login step (password already verified; user id waits in the session)
Route::get('two-factor-challenge', [TwoFactorChallengeController::class, 'show'])->name('two-factor.challenge');
Route::post('two-factor-challenge', [TwoFactorChallengeController::class, 'store'])->middleware('throttle:5,1');

// Every user: own account security (two-factor authentication). Outside the 2FA requirement below,
// so an admin who still has to set up 2FA can reach this page.
Route::middleware(['auth', 'auth.session'])->group(function () {
    Route::get('account/security', [AccountSecurityController::class, 'show'])->name('account.security');
    Route::post('account/two-factor', [AccountSecurityController::class, 'enable'])->name('account.two-factor.enable');
    Route::post('account/two-factor/confirm', [AccountSecurityController::class, 'confirm'])->middleware('throttle:10,1')->name('account.two-factor.confirm');
    Route::post('account/two-factor/recovery-codes', [AccountSecurityController::class, 'regenerateRecoveryCodes'])->name('account.two-factor.recovery-codes');
    Route::delete('account/two-factor', [AccountSecurityController::class, 'disable'])->middleware('throttle:10,1')->name('account.two-factor.disable');
});

// Protected Routes (Requires Login; sessions end when the password changes; admins need 2FA)
Route::middleware(['auth', 'auth.session', EnsureAdminHasTwoFactor::class])->group(function () {
    // Operator & Admin: server changes, scans and remediation scripts
    Route::middleware('can:manage-servers')->group(function () {
        Route::post('servers/test-connection', [ServerController::class, 'testRawConnection'])->middleware('throttle:ssh')->name('servers.test-raw-connection');
        Route::resource('servers', ServerController::class)->except(['index', 'show']);
        Route::post('servers/{server}/test-connection', [ServerController::class, 'testConnection'])->middleware('throttle:ssh')->name('servers.test-connection');
        Route::post('servers/{server}/scan', [ServerController::class, 'scan'])->middleware('throttle:scans')->name('servers.scan');
        Route::post('servers/{server}/scan/cancel', [ServerController::class, 'cancelScan'])->middleware('throttle:scans')->name('servers.scan.cancel');
        Route::get('servers/{server}/generate-script', [RecommendationController::class, 'generateScript'])->name('servers.generate-script');
        Route::patch('recommendations/{recommendation}/status', [RecommendationController::class, 'updateStatus'])->name('recommendations.status');
    });

    // Admin only: free-form shell on a server. Commands run as the SSH login user, who could plant a
    // wrapper that captures the stored su/sudo password, so this is not given to operators.
    Route::post('servers/{server}/terminal', [ServerController::class, 'executeCommand'])
        ->middleware(['can:use-terminal', 'throttle:ssh'])
        ->name('servers.terminal');

    // All roles (including viewer): read-only pages
    Route::get('/', [DashboardController::class, 'index'])->name('dashboard');
    Route::resource('servers', ServerController::class)->only(['index', 'show']);
    Route::get('servers/{server}/scan-status', [ServerController::class, 'scanStatus'])->name('servers.scan-status');
    Route::get('scan-activity', [ScanActivityController::class, 'index'])->name('scan-activity.index');
    Route::get('scan-activity/feed', [ScanActivityController::class, 'feed'])->name('scan-activity.feed');
    Route::get('scoring', [ServerScoreController::class, 'index'])->name('scoring.index');
    Route::get('scoring/{server}', [ServerScoreController::class, 'show'])->name('scoring.show');
    Route::get('recommendations', [RecommendationController::class, 'index'])->name('recommendations.index');

    // Exports: printable report (save as PDF from the print dialog) and CSV files
    Route::get('servers/{server}/report', [ReportController::class, 'server'])->name('reports.server');
    Route::get('servers/{server}/report.csv', [ReportController::class, 'serverCsv'])->name('reports.server.csv');
    Route::get('reports/servers.csv', [ReportController::class, 'fleetCsv'])->name('reports.fleet.csv');

    // Admin only: re-trust a changed SSH host key
    Route::post('servers/{server}/reset-host-key', [ServerController::class, 'resetHostKey'])
        ->name('servers.reset-host-key')
        ->middleware('can:reset-host-keys');

    // Admin only: audit trail
    Route::get('audit-logs', [AuditLogController::class, 'index'])
        ->name('audit-logs.index')
        ->middleware('can:view-audit-log');

    // Admin only: user management
    Route::resource('users', UserController::class)->except(['show'])->middleware('can:manage-users');
    Route::delete('users/{user}/two-factor', [AccountSecurityController::class, 'adminReset'])
        ->name('users.two-factor.reset')
        ->middleware('can:manage-users');
});
