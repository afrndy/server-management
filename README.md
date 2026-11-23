# Velzon Server Management & Performance Optimizer

A web application built with **PHP 8.3 & Laravel 13** featuring an interface inspired by **[Themesbrand Velzon Analytics Dashboard](https://themesbrand.com/velzon/html/master/dashboard-analytics.html)**.

Designed for systems engineers, site reliability engineers (SRE), and DevOps teams to manage Linux servers over SSH, run deep configuration audits (*Nginx, Apache/httpd, PHP-FPM, SSH, Firewall, Fail2ban*), analyze real-time logs (*Access logs, Error logs, Auth brute-force logs, Kernel Syslog*), and receive **actionable speed and stability recommendations** with ready-to-run remediation scripts.

---

## 🚀 Key Features

### 1. SSH Server Management & Encrypted Credentials
- Connect and manage multiple Linux nodes (Ubuntu, Debian, AlmaLinux, CentOS, RHEL, Rocky, etc.).
- Dual authentication methods: **SSH Password** or **SSH Private Key** (OpenSSH / PEM) with optional passphrase.
- All sensitive credentials are encrypted at rest via Laravel's native encryption casts (`encrypted`).
- Real-time **Test SSH** button to verify connectivity, OS release, and uptime via Ajax.
- Powered by pure-PHP `phpseclib4` SSH2 implementation (no native C extension required, works cross-platform on Windows and Linux).

### 2. Deep Configuration Scanner
Zero-agent inspection running securely over SSH:
- **Hardware & Resource Metrics**: CPU model, core count, RAM usage/free, Swap allocation, Disk usage, Uptime, and 1m/5m/15m Load Averages.
- **Nginx Web Server Audit**:
  - Version, active service state, and automated syntax check (`nginx -t`).
  - Worker processes verification (ensuring it is set to `auto` across all CPU cores).
  - Worker connections capacity check (detecting concurrency limits).
  - Gzip compression status (verifying compressed HTML, CSS, JS, and JSON delivery).
  - FastCGI buffering optimization (`fastcgi_buffer_size`, `fastcgi_buffers`) to prevent slow disk I/O spooling.
  - Connection timeouts (`keepalive_timeout`) and client payload limits (`client_max_body_size`).
- **Apache / httpd Audit**:
  - MPM mode detection (`mpm_event` vs memory-heavy `mpm_prefork`).
  - Mod deflate (gzip), mod rewrite, and KeepAlive status checks.
- **PHP & PHP-FPM Audit**:
  - **Zend OPcache** verification (ensuring bytecode is cached in memory rather than recompiled per request).
  - PHP memory limit, max execution time, and file upload size checks.
  - PHP-FPM process pool status (`pm.max_children`).
- **Security & SSH Hardening Audit**:
  - `PermitRootLogin` audit (verifying root cannot be targeted directly).
  - `PasswordAuthentication` audit (enforcing SSH key-only access).
  - Default SSH port 22 check.
  - Firewall status (`UFW` / `firewalld`).
  - Intrusion prevention via `Fail2ban`.
  - Open listening ports overview (`ss -tulpn` / `netstat`).
  - Pending security updates tracking.

### 3. Real-Time Log Reader & Analyzer
- **Nginx & Apache Access Logs**:
  - HTTP status distribution: `2xx` (success), `3xx` (redirect), `4xx` (client errors), and `5xx` (server errors).
  - Exploitation scanner detection (automated probes for `.env`, `.git`, `wp-login`, `phpmyadmin`).
  - Top client IP addresses.
- **Nginx & Apache Error Logs**:
  - Recurring `502 Bad Gateway` and `upstream prematurely closed connection` detection.
  - `Connection refused` alerts (downed backend socket/port).
  - `worker_connections are not enough` exhaustion alerts.
- **Auth / SSH Logs (`/var/log/auth.log` & `/var/log/secure`)**:
  - **SSH Brute-Force** attack detection.
  - Total failed authentication counts, targeted usernames (`root`, `admin`), and top attacker IPs.
- **Syslog & Kernel Logs**:
  - **Linux OOM-Killer** detection (identifying when processes were forcefully terminated due to memory exhaustion).

### 4. Recommendation & Performance Tuning Engine
- **Categorized by Urgency**: *Critical* (Red), *Warning* (Yellow), *Info* (Blue).
- **Bottleneck Analysis**: Clear explanation of why a setting slows down the server.
- **Performance Impact**: Concrete expected gains (e.g., *"Saves up to 70% bandwidth and accelerates page loading 2-3x"*).
- **One-Click Copy Bash Command**: Copyable bash command ready to apply directly on the remote server.
- **One-Click Consolidated Fix Script**: Download a complete shell script (`.sh`) bundling all recommendations for automated execution.

### 5. Interactive SSH Web Terminal
- Built-in web terminal console to run live diagnostic bash commands on any connected server.
- One-click diagnostic shortcuts: `top`, `free -m`, `df -h`, `nginx -t`, `status php-fpm`, `ufw status`.

### 6. Velzon Dashboard Analytics Theme (Themesbrand)
- Dark charcoal sidebar with RemixIcon & Bootstrap Icons.
- Live system status pulse indicator in the top navbar.
- Velzon metric cards (Total Servers, Speed Index, Security Score, Critical Issues).
- Interactive **ApexCharts** (Comparison bar chart, Web server donut chart, Radial performance & security gauges).

---

## 🛠️ Installation & Getting Started

### Prerequisites:
- PHP >= 8.2 (with `pdo_mysql`, `openssl`, `mbstring`, `curl` extensions enabled)
- MySQL / MariaDB Server (port 3306)

### Database Configuration (`.env`):
```env
DB_CONNECTION=mysql
DB_HOST=127.0.0.1
DB_PORT=3306
DB_DATABASE=server_management
DB_USERNAME=root
DB_PASSWORD=
```

### Running the Application:
Simply execute the **`start-app.bat`** script in the project root:
```cmd
start-app.bat
```
*This script starts MariaDB, the queue worker, the scheduler and the web server.*

Scans run in the **queue worker**, not in the web server. Without a worker, scans stay in *Queued*. To start each part by hand, use separate terminals:
```cmd
php artisan serve
php artisan queue:work --timeout=660 --tries=1
php artisan schedule:work
```
After changing PHP code, run `php artisan queue:restart` so the worker reloads it.

Open your web browser and navigate to:
```
http://127.0.0.1:8000
```

### 🔐 Login:
Set `ADMIN_SEED_PASSWORD` in `.env`, then run `php artisan db:seed --class=UserSeeder`. This creates the `admin` and `admin@admin.com` accounts. Without that variable the password is the insecure default `admin`, so always set it. Passwords need at least 10 characters with letters and numbers. Two-factor authentication (TOTP) can be enabled from *Account Security*.
