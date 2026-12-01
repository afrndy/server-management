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
- Built-in web terminal console to run live diagnostic bash commands on any connected server. **Admins only**: a shell as the login user could capture a stored su/sudo password, so operators do not get it. Commands are written to the audit log with passwords masked.
- One-click diagnostic shortcuts: `top`, `free -m`, `df -h`, `nginx -t`, `status php-fpm`, `ufw status`.

### 6. Velzon Dashboard Analytics Theme (Themesbrand)
- Dark charcoal sidebar with RemixIcon & Bootstrap Icons.
- Live system status pulse indicator in the top navbar.
- Velzon metric cards (Total Servers, Speed Index, Security Score, Critical Issues).
- Interactive **ApexCharts** (Comparison bar chart, Web server donut chart, Radial performance & security gauges).

---

## 🛠️ Installation & Getting Started

For a production server, use [Docker Compose](#-deploy-with-docker-compose-production) instead. The steps below are for running the app on your own machine.

### Prerequisites:
- PHP 8.3 or newer (with `pdo_mysql`, `openssl`, `mbstring`, `curl` extensions enabled)
- [Composer](https://getcomposer.org/)
- MySQL / MariaDB Server (port 3306)

Node.js is not needed: the dashboard loads its CSS and JavaScript without a build step.

### 1. Get the code and install dependencies
```bash
git clone <your repository URL> server-management
cd server-management
composer install
```

### 2. Create `.env` and the application key
```bash
cp .env.example .env
php artisan key:generate
```
On Windows `cmd`, use `copy .env.example .env` instead of `cp`.

> **Keep `APP_KEY` safe and never change it.** Saved SSH passwords, private keys and 2FA secrets are encrypted with it. If it is lost or replaced, every stored server credential becomes unreadable.

### 3. Configure the database
Create an empty database, for example:
```sql
CREATE DATABASE server_management CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
```
Then set the connection in `.env`:
```env
DB_CONNECTION=mysql
DB_HOST=127.0.0.1
DB_PORT=3306
DB_DATABASE=server_management
DB_USERNAME=root
DB_PASSWORD=
```

### 4. Create the tables and the first administrator
Replace every `changeme` value in `.env`. Set `ADMIN_SEED_PASSWORD` to at least 10 characters with letters and numbers, then run:
```bash
php artisan migrate
php artisan db:seed --class=UserSeeder
```
This creates the `admin@admin.com` account. The seeder stops if the variable is missing or too weak.

### 5. Running the Application:
On Windows, execute the **`start-app.bat`** script in the project root:
```cmd
start-app.bat
```
*This script starts MariaDB, the queue worker, the scheduler and the web server. It expects MariaDB at `D:\mariadb`; edit the path in the script if yours is elsewhere, or start MySQL yourself first.*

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
Sign in as `admin@admin.com` with the `ADMIN_SEED_PASSWORD` from step 4, then change the password. Admin accounts must set up two-factor authentication (TOTP) under *Account Security* before they can use other pages; set `REQUIRE_ADMIN_2FA=false` in `.env` to turn this off (not recommended).

---

## 🐳 Deploy with Docker Compose (production)

The repository ships a production stack in `docker-compose.yml`:

| Container | What it does |
|---|---|
| `web` | Caddy. Serves `public/`, passes PHP requests to `app`, and gets a Let's Encrypt certificate when you give it a domain name |
| `app` | PHP 8.3 FPM running the Laravel application |
| `queue` | `php artisan queue:work`: runs the scans (without it, scans stay *Queued*) |
| `scheduler` | `php artisan schedule:work`: daily pruning of old scan history (scans are only started by hand) |
| `mysql` | MySQL 8.4. Not published outside the Docker network |
| `migrate` | Runs `php artisan migrate --force` on every start, then exits. The other app containers wait for it |

Data lives in named volumes: `mysql-data` (database), `storage` (logs, compiled views) and `caddy-data` (certificates).

### 1. Prepare the server

- A Linux server with **Docker Engine** and the **Compose plugin** (`docker compose version` should print v2.x). See <https://docs.docker.com/engine/install/>.
- For HTTPS: a DNS `A` record pointing your domain (for example `monitor.example.com`) at the server, and ports **80** and **443** open to the internet. Let's Encrypt needs both.
- The server must be able to reach your managed servers over SSH (usually port 22).

### 2. Get the code

```bash
git clone <your repository URL> server-management
cd server-management
```

### 3. Create `.env`

```bash
cp .env.example .env
chmod 600 .env
```

Edit `.env` and set at least these values:

```env
APP_NAME="Server Management"
APP_URL=https://monitor.example.com
SITE_ADDRESS=monitor.example.com

DB_DATABASE=server_management
DB_USERNAME=server_management      # not "root": the MySQL image creates this user
DB_PASSWORD=<long random password>
DB_ROOT_PASSWORD=<another long random password>

ADMIN_SEED_PASSWORD=<initial admin password, 10+ characters with letters and numbers>

LOG_LEVEL=warning
```

`ADMIN_SEED_PASSWORD` is checked against the Have I Been Pwned list of leaked passwords, so a common or reused password is refused. Use a random one: `openssl rand -base64 18 | tr -d '/+='`. Do not reuse it for `DB_PASSWORD` or `DB_ROOT_PASSWORD`.

`SITE_ADDRESS` is required: `docker compose up` refuses to start without it. In production the session cookie is HTTPS-only by default (`SESSION_SECURE_COOKIE` defaults to true when `APP_ENV=production`).

`docker-compose.yml` itself sets `APP_ENV=production`, `APP_DEBUG=false`, `LOG_CHANNEL=stderr` and the database host, so you do not need to change `DB_HOST`. Mail and alert settings (`MAIL_*`, `ALERT_*`) work the same as without Docker. Configure an alert channel: besides scan results, security events are alerted (host key changed or reset, 2FA disabled or locked, a new or promoted admin, repeated failed sign-ins).

A random password can be made with `openssl rand -base64 24`.

### 4. Build the images and (optionally) set the application key

```bash
docker compose build
```

If `APP_KEY` in `.env` is empty, the first start generates one and keeps it in the `storage` volume at `storage/app/.app-key`. To manage the key yourself instead, run `docker compose run --rm --no-deps --entrypoint php app artisan key:generate --show` and copy the printed `base64:...` value into `.env` as `APP_KEY=base64:...`. A key in `.env` always wins.

> **Keep `APP_KEY` safe and never change it.** The stored SSH passwords, private keys and 2FA secrets are encrypted with it. If the key is lost or replaced, every saved server credential becomes unreadable. Back up the key together with the database. A generated key is deleted by `docker compose down -v`; copy it out with `docker compose exec app cat storage/app/.app-key`.

### 5. Start the stack

```bash
docker compose up -d
docker compose ps
```

`migrate` should show *Exited (0)*, and the other containers *running*. The first start of `web` with a domain takes a few seconds while Caddy requests the certificate.

### 6. Create the first administrator

```bash
docker compose exec app php artisan db:seed --class=UserSeeder --force
```

Open `https://monitor.example.com`, sign in as `admin@admin.com` with `ADMIN_SEED_PASSWORD`, then change the password and turn on two-factor authentication under *Account Security*. You can remove `ADMIN_SEED_PASSWORD` from `.env` afterwards.

### Everyday tasks

| Task | Command |
|---|---|
| Follow the logs | `docker compose logs -f app queue scheduler web` |
| Run an artisan command | `docker compose exec app php artisan <command>` |
| Send a test alert | `docker compose exec app php artisan alerts:test` |
| Stop / start | `docker compose stop` / `docker compose start` |
| Update to new code | `git pull && docker compose build && docker compose up -d` (migrations run by themselves) |
| Back up the database | `docker compose exec -T mysql sh -c 'exec mysqldump -u root -p"$MYSQL_ROOT_PASSWORD" --single-transaction "$MYSQL_DATABASE"' > backup-$(date +%F).sql` |
| Restore a backup | `docker compose exec -T mysql sh -c 'exec mysql -u root -p"$MYSQL_ROOT_PASSWORD" "$MYSQL_DATABASE"' < backup.sql` |

After changing `.env`, run `docker compose up -d` again so the containers pick up the new values. `docker compose down` keeps the volumes. `docker compose down -v` **deletes the database**.

### Without a domain name

For a first test, or on a network only you can reach (VPN, office LAN), use plain HTTP:

```env
SITE_ADDRESS=:80
APP_URL=http://<server IP>
SESSION_SECURE_COOKIE=false
```

- `SITE_ADDRESS` must be exactly `:80`. An IP address or a domain here turns on HTTPS, and Caddy redirects every request to `https://`.
- `SESSION_SECURE_COOKIE=false` is required. Without it the session cookie is HTTPS-only, and sign-in returns to the login page every time.
- To use another host port (when 80 is taken), set `HTTP_PORT`, keep `SITE_ADDRESS=:80` (the port inside the container), and include the port in `APP_URL`:

  ```env
  HTTP_PORT=8099
  APP_URL=http://<server IP>:8099
  ```

  Open `http://<server IP>:8099`, and allow the port in the firewall if one is active (`ufw allow 8099/tcp`).

Check from the server with `curl -I http://127.0.0.1:<HTTP_PORT>`: it should answer `302` to `/login` over `http://`, and the `Set-Cookie` lines should not contain `secure`.

Passwords and SSH credentials then cross the network unencrypted, so do not use this over the internet.

### Troubleshooting

- **Scans stay in *Queued*.** Check `docker compose logs queue`. The worker must be running.
- **The certificate is not issued.** The DNS record must point at this server, and ports 80 and 443 must be reachable from the internet. See `docker compose logs web`.
- **`container server-management-mysql-1 is unhealthy`.** See `docker compose logs mysql`. `MYSQL_USER="root" ... cannot be used for the root user` means `DB_USERNAME=root`: set it to another name (for example `server_management`). The MySQL container only reads the `DB_*` values when its volume is empty, so after fixing `.env` on a fresh install run `docker compose down -v && docker compose up -d` (this **deletes the database**).
- **`required variable ... is missing a value`.** The named variable (`DB_ROOT_PASSWORD`, `SITE_ADDRESS`, ...) is missing in `.env`. In `.env.example` the Docker-only lines are commented out: remove the leading `#`.
- **The browser always goes to `https://` or drops the port.** If `SITE_ADDRESS` was once a domain or an IP, Caddy answered with a permanent (308) redirect and the browser cached it. Check with `curl -I http://<server IP>:<HTTP_PORT>` from your PC: if that answers `302` to `http://.../login`, the server is fine. Clear the browser cache, close every private window, or try another browser.
- **MySQL already runs on the host (port 3306 is taken).** No change needed. The MySQL container publishes no port, and `docker-compose.yml` always sets `DB_PORT=3306` inside the Docker network, so changing `DB_PORT` in `.env` has no effect and does not clash with the host.
- **`SSL_ERROR_INTERNAL_ERROR_ALERT` / `ERR_SSL_PROTOCOL_ERROR` with `SITE_ADDRESS=:80`.** The browser opened the HTTPS port (`HTTPS_PORT`, or `https://` without a port). In plain-HTTP mode only `HTTP_PORT` serves the app: type the full `http://<server IP>:<HTTP_PORT>`.
- **`The given password has appeared in a data leak`** when seeding. `ADMIN_SEED_PASSWORD` is on the leaked-password list. Set a random one in `.env`, run `docker compose up -d`, then seed again.
- **`migrate` exited with an error.** `docker compose logs migrate`. Usually the `DB_*` values in `.env` do not match what MySQL was first created with: the MySQL container only reads them when its volume is empty.
- **SSH to the server drops after `docker compose up -d`.** The Docker network overlaps the server's LAN/VPN or your own network. Compare `ip route` with `docker network inspect server-management_default`, set `DOCKER_SUBNET` in `.env` to a free range, then `docker compose down && docker compose up -d`. If the overlap is `docker0` (172.17.0.0/16), also set `"bip"` and `"default-address-pools"` in `/etc/docker/daemon.json` and restart Docker.
- **A scan is cut off when stopping.** `docker compose stop` gives a running scan 2 minutes to finish its current stage.
- **"SSH host key has CHANGED".** No credentials were sent. Check on the server console whether it was reinstalled or its keys rotated (`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`). If so, an admin pastes that `SHA256:…` fingerprint next to *Reset host key* on the server page, so only that key is trusted.
- **The Host / IP field is refused ("points at this application itself" or "resolves to a loopback…").** Loopback, link-local (including 169.254.169.254), multicast and this stack's own container names (`mysql`, `app`, …) are refused as SSH targets.

### Security notes

- The images are pinned by digest (`Dockerfile`, `docker-compose.yml`). To update one, look up the new digest with `docker buildx imagetools inspect <image:tag>` and replace it.
- The containers run without Linux capabilities (Caddy keeps only `NET_BIND_SERVICE`) and with `no-new-privileges`.
- The audit trail is in the app database. For an off-host copy, ship the containers' stderr (`docker compose logs`) and the `audit_logs` table to a log server or SIEM.
