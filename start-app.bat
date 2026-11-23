@echo off
echo ========================================================
echo  Velzon Server Management - Launching Application
echo ========================================================
echo.

:: Check if port 3306 is open
netstat -ano | findstr ":3306" >nul 2>&1
if %errorlevel% neq 0 (
    echo [1/2] Starting MySQL / MariaDB Server in the background...
    start /b "" "D:\mariadb\bin\mysqld.exe" --datadir="D:\mariadb\data"
    timeout /t 2 >nul
) else (
    echo [1/2] MySQL Server is already running on port 3306.
)

echo [2/2] Launching Laravel Development Server...
echo Open your browser at: http://127.0.0.1:8000
echo.
php artisan serve
