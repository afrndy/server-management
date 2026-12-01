@echo off
cd /d "%~dp0"
echo ========================================================
echo  Velzon Server Management - Launching Application
echo ========================================================
echo.

:: Check if port 3306 is open
netstat -ano | findstr ":3306" >nul 2>&1
if %errorlevel% neq 0 (
    echo [1/4] Starting MySQL / MariaDB Server in the background...
    start /b "" "D:\mariadb\bin\mysqld.exe" --datadir="D:\mariadb\data" --bind-address=127.0.0.1
    timeout /t 2 >nul
) else (
    echo [1/4] MySQL Server is already running on port 3306.
)

:: Background scans run in the queue worker; without it scans stay "queued".
echo [2/4] Starting queue worker (background scans) in a separate window...
start "Server Management - Queue Worker" /min php artisan queue:work --timeout=660 --tries=1

:: Daily pruning of old scan history (scans themselves are started by hand).
echo [3/4] Starting scheduler (history pruning) in a separate window...
start "Server Management - Scheduler" /min php artisan schedule:work

echo [4/4] Launching Laravel Development Server...
echo Open your browser at: http://127.0.0.1:8000
echo.
echo Keep the "Queue Worker" and "Scheduler" windows open while using the app.
echo.
php artisan serve
