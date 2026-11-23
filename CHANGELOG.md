# Catatan Pekerjaan

Ringkasan semua perubahan yang dikerjakan pada aplikasi Velzon Server Management, berurutan dari yang pertama. Setiap bagian mencantumkan commit git-nya. Untuk detail kode, lihat `git show <commit>`.

**Status akhir:** 311 test lulus. Seluruh teks antarmuka berbahasa Inggris.

## Daftar isi

1. [Perbaikan awal & akses root](#1-perbaikan-awal--akses-root-cf1610a)
2. [Rule key rekomendasi](#2-rule-key-rekomendasi-9830f7c)
3. [Host key SSH](#3-pin-host-key-ssh-f979fc2)
4. [Audit log, scan background, kebijakan password](#4-audit-log-scan-background-kebijakan-password-1f0cbdb)
5. [Scan terjadwal, retensi, grafik tren](#5-scan-terjadwal-retensi-grafik-tren-e49aa14)
6. [Dukungan RHEL / AlmaLinux / Rocky](#6-dukungan-rhel--almalinux--rocky-280295a)
7. [Alert email & Telegram](#7-alert-email--telegram-78d4f89)
8. [2FA & pengerasan login](#8-2fa--pengerasan-login-0fb597a)
9. [Audit konfigurasi modular](#9-audit-konfigurasi-modular-3dc2ad5)
10. [Peringatan queue worker](#10-peringatan-queue-worker-ecca4c4)
11. [Dialog progres scan](#11-dialog-progres-scan-02420de)
12. [Halaman Scan Activity](#12-halaman-scan-activity-1479687)
13. [Cancel scan](#13-cancel-scan-105d8bf)
14. [Dialog progres muncul sekali](#14-dialog-progres-muncul-sekali-a058bda)
15. [Perbaikan timeout perintah SSH](#15-perbaikan-timeout-perintah-ssh-7275b75)
16. [Pemeriksaan database](#16-pemeriksaan-database-belum-di-commit)
17. [Hardening OS berbasis CIS](#17-hardening-os-berbasis-cis-belum-di-commit)
18. [Pembacaan log lebih lengkap](#18-pembacaan-log-lebih-lengkap-belum-di-commit)
19. [Export laporan](#19-export-laporan-belum-di-commit)
20. [Cara menjalankan](#cara-menjalankan)
21. [Hal yang belum diuji / belum dikerjakan](#hal-yang-belum-diuji--belum-dikerjakan)

---

## 1. Perbaikan awal & akses root (`cf1610a`)

- Seluruh temuan dari kajian awal proyek diperbaiki.
- **Scan dengan user non-root.** Sebelumnya scan tanpa root diam-diam menghasilkan data kosong. Sekarang:
  - Aplikasi mendeteksi cara mendapat root: login sebagai root, `sudo`, atau `su`.
  - Form server punya pilihan **Automatic / sudo / su**, plus password untuk elevasi.
  - Password diketik lewat PTY, tidak pernah ada di command line.
  - Pemeriksaan yang tidak bisa dibaca ditandai **"Not verified"** dan tidak mengurangi skor.
- Perbaikan keamanan:
  - Kredensial tersimpan tidak lagi bisa bocor lewat `server_id` atau perubahan target pada tes koneksi.
  - Pesan "Permission denied" di dalam isi log tidak lagi dianggap log tak terbaca.
  - Perbaikan MySQL error 1093 saat pruning.
- Teks bahasa Indonesia di antarmuka diganti ke bahasa Inggris.
- Halaman login tidak lagi mengisi otomatis `admin`.

## 2. Rule key rekomendasi (`9830f7c`)

- Setiap rekomendasi punya `rule_key` yang stabil.
- Tanda **Resolved** bertahan setelah scan ulang selama masalahnya masih terdeteksi. Temuan yang sudah tidak terdeteksi dihapus.

## 3. Pin host key SSH (`f979fc2`)

- Host key dicatat saat koneksi pertama (trust on first use), dengan sidik jari format OpenSSH `SHA256:`.
- Jika host key berubah, koneksi **ditolak sebelum kredensial dikirim**. Kejadiannya dicatat sebagai event keamanan.
- Admin bisa mereset host key yang dipercaya dari halaman server.

## 4. Audit log, scan background, kebijakan password (`1f0cbdb`)

- **Audit log** (khusus admin): siapa melakukan apa dan kapan, tanpa pernah menyimpan nilai rahasia.
- **Scan di background** lewat queue database (job `ScanServer`, unik per server) sehingga browser tidak menunggu.
- Kebijakan password: minimal 10 karakter, mengandung huruf dan angka.

## 5. Scan terjadwal, retensi, grafik tren (`e49aa14`)

- Scheduler: `servers:scan-all` (scan semua server) dan `scans:prune` (hapus riwayat lama) setiap hari.
- Grafik tren skor performa dan keamanan di halaman scoring.
- Konfigurasi di `config/monitoring.php`.

## 6. Dukungan RHEL / AlmaLinux / Rocky (`280295a`)

- Deteksi keluarga OS dari `/etc/os-release`.
- Update keamanan dihitung lewat `dnf`/`yum updateinfo`.
- Perintah perbaikan menyesuaikan keluarga OS (firewalld, `/etc/httpd`, `/etc/php.ini`, EPEL untuk fail2ban, dan seterusnya).

## 7. Alert email & Telegram (`78d4f89`)

- Alert dikirim untuk masalah kritis yang **baru** muncul, untuk server yang tidak bisa dijangkau (hanya saat transisi), dan untuk perubahan host key.
- Perintah uji: `php artisan alerts:test`.
- Konfigurasi lewat `.env` (`ALERT_MAIL_TO`, token Telegram).

## 8. 2FA & pengerasan login (`0fb597a`)

- 2FA TOTP (RFC 6238) dengan pencegahan replay kode dan kode pemulihan sekali pakai.
- Secret 2FA disimpan terenkripsi.
- Halaman *Account Security* dengan QR code. Admin bisa mereset 2FA pengguna lain.
- Tantangan login 2FA kedaluwarsa dalam 5 menit.
- Perbaikan `ExampleTest` supaya sesuai halaman login yang baru.

## 9. Audit konfigurasi modular (`3dc2ad5`)

Menjawab pertanyaan "bisakah aplikasi ini membaca konfigurasi dan memberi rekomendasi?".

**Fondasi.** Folder `app/Services/ConfigAudit/`:
- Satu class per aturan (`ConfigCheck`), dikumpulkan di `ConfigAuditor`.
- Skor dan rekomendasi berasal dari class yang sama. Judul rekomendasi lama dipertahankan agar tanda Resolved tetap bertahan.
- Menambah aturan baru = membuat satu class dan mendaftarkannya.

**Nginx** (dari `nginx -T`, termasuk semua `include`), dicek per server block:
- protokol TLS lemah
- security headers
- HTTPS dan redirect HTTP ke HTTPS
- aturan blokir `.env`/`.git`
- `autoindex`
- `server_tokens`
- ditambah aturan lama: gzip, worker, FastCGI buffers, `nginx -t`

**Apache** (dari semua file yang benar-benar dimuat):
- `ServerTokens`/`ServerSignature`
- `TraceEnable`
- `Timeout`
- `KeepAlive`
- `Options Indexes`
- `SSLProtocol`
- headers
- HTTPS per VirtualHost

**PHP / PHP-FPM:**
- `php.ini` dibaca dari **FPM** (cadangan: CLI), bukan CLI saja.
- Pool dibaca lewat `php-fpm -tt`.
- Memori worker diukur, lalu `pm.max_children` dihitung dari RAM yang tersisa.
- Pool yang mentok (dari log FPM) disarankan dinaikkan.
- `pm.max_requests`, ukuran OPcache, `expose_php`, `display_errors`, `allow_url_include`, keamanan session, dan fungsi berbahaya.
- Versi PHP yang sudah EOL.

**TLS:** tanggal kedaluwarsa setiap sertifikat yang dirujuk vhost. Peringatan di bawah 30 hari, kritis di bawah 14 hari atau jika sudah kedaluwarsa.

**Keamanan data:**
- Dump konfigurasi hanya di-parse dan **tidak disimpan**, karena bisa memuat password.
- Pool FPM tidak menyimpan nilai `env[...]`.
- Satu bug serius ditemukan saat review dan diperbaiki: pendeteksi proses FPM bisa salah mengenali proses `sudo` miliknya sendiri.

**UI:**
- Tabel *Sites, HTTPS & Security Headers* dan tabel pool FPM beserta ukuran yang disarankan.
- Status baru **Advisory** (tanpa potongan skor).
- Kategori baru **TLS**.

## 10. Peringatan queue worker (`ecca4c4`)

- Jika scan menunggu di antrean lebih dari 1 menit, halaman server menampilkan peringatan bahwa queue worker tidak berjalan, lengkap dengan perintah untuk menyalakannya.

## 11. Dialog progres scan (`02420de`)

- Dialog lama memakai timer palsu dan hilang setelah redirect.
- Sekarang scanner melaporkan tahap sebenarnya (kolom `scan_step`): connecting, system, services, security, config, logs, recommendations.
- Dialog mengikuti scan sampai selesai, lalu memuat ulang hasilnya. Dialog tetap muncul setelah halaman di-refresh.
- Tombol **Run in background** untuk menutup dialog.

## 12. Halaman Scan Activity (`1479687`)

- Menu baru **Scan Activity** dengan badge jumlah scan aktif.
- Isi halaman (refresh otomatis tiap 3 detik):
  - status queue worker (heartbeat): *Online*, *Busy*, atau *Not running*
  - scan yang antre atau berjalan, dengan tahap saat ini, pemicu, dan peminta
  - scan macet (lebih dari 30 menit) tetap tampil dengan tanda **Stalled**
  - 25 scan terakhir dengan hasil, skor, durasi, dan pesan error
- Badge Queued/Scanning di Server Fleet dan Dashboard. Tombol Scan dinonaktifkan selama scan berjalan.
- Kolom baru: `scan_trigger` dan `scan_requested_by`. Audit log scan kini mencatat `duration_seconds`.

## 13. Cancel scan (`105d8bf`)

| Kondisi scan | Perilaku |
|---|---|
| Masih antre | Job dihapus dari antrean dan lock unik dilepas, langsung batal |
| Sedang berjalan | Flag cancel diperiksa di setiap pergantian tahap. Scan berhenti sebelum hasil disimpan, jadi hasil sebelumnya tetap utuh |
| Macet (worker mati) | Status yang tertinggal dibersihkan (tombol **Clear**) |

- Pembatalan bukan error server: status tidak berubah dan tidak ada alert.
- Tombol Cancel ada di dialog progres, halaman server, dan Scan Activity, hanya untuk operator dan admin.
- Audit: `server.scan_cancel_requested` dan `server.scan_cancelled`.

## 14. Dialog progres muncul sekali (`a058bda`)

- Sebelumnya klik Scan membuka dialog, halaman reload, lalu dialog muncul lagi.
- Tombol Scan kini mengirim lewat fetch tanpa reload. Form biasa tetap menjadi cadangan.

## 15. Perbaikan timeout perintah SSH (`7275b75`)

**Masalah** (terlihat di server AlmaLinux "simgos"): scan gagal dengan `Please close the channel (1) before trying to open it again`.

**Penyebab:**
- Batas 10 detik untuk koneksi ikut berlaku untuk setiap perintah.
- Saat timeout, library SSH mengembalikan output setengah jadi **tanpa error** dan membiarkan channel terbuka. Perintah berikutnya lalu gagal.
- Di server sudo/su, output yang terpotong bisa terbaca sebagai jawaban lengkap.

**Perbaikan:**
- Perintah punya timeout sendiri 120 detik setelah login.
- Perintah yang benar-benar timeout melempar `CommandTimedOutException` (dengan nama perintahnya) dan channel-nya ditutup.

**Bukti:** scan simgos di server sungguhan selesai dalam 14 detik.

---

## 16. Pemeriksaan database (belum di-commit)

Scan sekarang memeriksa MySQL/MariaDB, PostgreSQL, dan Redis. Hasilnya disimpan di kolom baru `server_scans.database_config`.

- **Parser baru** `DatabaseParser`: satu perintah SSH membaca status, versi, alamat yang didengarkan (`ss`), dan beberapa pengaturan penting.
- **Password tidak pernah disimpan.** Baris `requirepass` Redis disamarkan di server (`requirepass <set>`), yang tersimpan hanya ada/tidaknya.
- **Check baru** di `Checks/Database`:
  - database terbuka ke semua alamat (Redis tanpa password: critical, lainnya: warning)
  - Redis tanpa password di localhost (advisory), Redis tanpa `maxmemory`
  - MySQL: akun anonim, `local_infile`, buffer pool InnoDB masih 128 MB di server besar
  - PostgreSQL: aturan `trust` di `pg_hba.conf`, `shared_buffers` masih default
- Pengaturan yang tidak bisa dibaca (tanpa root) dilaporkan satu kali sebagai **Not verified** per mesin, tidak dianggap lulus.
- Kategori rekomendasi baru `database` (filter di halaman Recommendations, lencana di dashboard).
- Scan lama tanpa data database tidak mendapat temuan baru.

## 17. Hardening OS berbasis CIS (belum di-commit)

Kolom baru `server_scans.hardening_config`, parser `HardeningParser`, check di `Checks/Os`.

- **Dibaca:** pengaturan kernel (sysctl), opsi sshd tambahan, izin file akun, akun berisiko, service berisiko, update otomatis, sinkronisasi waktu, AppArmor/SELinux, auditd.
- **Check:**
  - kernel: 6 pengaturan CIS (potongan 5, atau 10 bila 3 atau lebih salah)
  - SSH: `PermitEmptyPasswords yes` (critical), `X11Forwarding`, `MaxAuthTries` lebih dari 4
  - izin `/etc/shadow`, `/etc/gshadow`, `/etc/passwd`, `/etc/group`, `sshd_config`, `/etc/crontab`
  - akun tanpa password (critical), akun lain dengan uid 0 (critical)
  - telnet, rsh, FTP, TFTP aktif (critical), service lain yang tidak perlu (warning)
  - update otomatis, waktu, AppArmor/SELinux (warning), auditd (advisory)
- Hash password tidak pernah dibaca ke aplikasi: `/etc/shadow` hanya dicari field kosongnya di server.
- Nama akun dari server divalidasi dan di-quote sebelum masuk ke perintah perbaikan.
- Perbaikan SSH memakai file `00-server-hardening.conf` yang diurutkan pertama, karena sshd memakai nilai pertama yang ditemuinya.
- Output kosong dari server berarti "tidak ada data hardening": tidak ada temuan dan tidak ada catatan "tidak terverifikasi".

## 18. Pembacaan log lebih lengkap (belum di-commit)

- **Log web server dibaca dari semua file yang cocok** (sampai 10 file, baris terbaru), bukan hanya `access.log` dan `error.log`. Situs yang punya log sendiri sekarang ikut terbaca.
- **Sumber log baru:** Apache error, PHP-FPM, MySQL/MariaDB, PostgreSQL, Redis, Fail2ban. Tab log muncul otomatis di halaman server.
- **Parser diperkaya:**
  - auth: login berhasil, login root dengan password, login berhasil setelah banyak gagal dari IP yang sama (kemungkinan password tertebak), sudo gagal
  - web access: path yang paling sering diprobe, banjir POST ke `wp-login.php` dan `xmlrpc.php`
  - syslog: filesystem jadi read-only, task macet, segfault, service systemd gagal
- **Rekomendasi dari log:** setiap temuan baru punya rekomendasi (kategori `log_issue`). Kebanyakan berisi perintah pemeriksaan, karena perbaikan yang tepat tergantung penyebabnya.
- Test lama disesuaikan: tiruan SSH sekarang mengenali perintah log web server yang baru.

## 19. Export laporan (belum di-commit)

Tanpa dependency baru (aturan proyek: tidak mengubah dependency tanpa izin).

- **Laporan cetak** per server: `/servers/{server}/report`. Halaman mandiri siap cetak, simpan sebagai PDF lewat tombol **Print / Save as PDF** di browser.
- **CSV per server:** `/servers/{server}/report.csv`, satu baris per check.
- **CSV seluruh server:** `/reports/servers.csv`, satu baris per server (skor, grade, jumlah rekomendasi terbuka).
- Semua peran, termasuk viewer, bisa membuka laporan. Laporan **tidak memuat** perintah perbaikan, kredensial, atau teks log mentah.
- Setiap export dicatat di audit log (`report.exported`).
- **Keamanan CSV:** sel teks yang diawali `=`, `+`, `-`, `@` diberi apostrof di depan supaya Excel tidak menjalankannya sebagai rumus. Teks ini bisa berasal dari server yang discan. Angka asli (misalnya `-20`) tidak diubah.
- Tombol export ada di halaman Scorecard server dan halaman Scoring.

## 20. Perbaikan dari review keamanan bagian 16 sampai 19

Review keamanan menemukan dua masalah di pembacaan log baru dan dua XSS lama. Semua sudah diperbaiki.

- **Symlink di folder log.** Log dibaca sebagai root, padahal folder log PostgreSQL, Redis, dan MySQL bisa ditulisi akun service-nya. Akun itu bisa menaruh symlink ke `/etc/shadow` dan scan akan membacanya. Sekarang hanya file biasa yang dibaca. Setiap file dibuka dengan `dd iflag=nofollow` sehingga symlink ditolak saat file dibuka, tanpa celah race. Nama file dibaca per baris, jadi spasi atau `*` di nama file tidak lagi dipecah atau diekspansi. Yang dibaca maksimal 1 MB terakhir per file. Sudah diuji di bash sungguhan (WSL).
- **Password di log database.** Pernyataan SQL yang gagal, misalnya `CREATE ROLE ... PASSWORD '...'`, ikut tercatat di log. Baris mentah log MySQL, PostgreSQL, dan Redis sekarang tidak disimpan. Temuannya tetap dihitung dari log lengkap. Di log lain, `PASSWORD '...'`, `IDENTIFIED BY '...'`, dan `password=...` disamarkan menjadi `<redacted>`.
- **XSS di tombol Copy** (kode lama). Isi log bisa menjalankan JavaScript lewat `addslashes` di dalam template literal, misalnya dari User-Agent jahat di access log. Tombol Copy kini membaca teks dari atribut `data-copy`.
- **XSS nama server di grafik dashboard** (kode lama). `{!! json_encode() !!}` diganti `@json()`.

## 21. Temuan dari scan server sungguhan

Bagian 16 sampai 20 diuji dengan scan nyata ke **simgos** (AlmaLinux 9.4, login root) dan **bucket s3** (Ubuntu 26.04, lewat sudo). Kedua scan selesai tanpa error. Dua bug ditemukan dan diperbaiki:

- **Sisa prompt sudo-rs masuk ke output.** Ubuntu 26.04 memakai sudo-rs, yang menampilkan prompt sebagai `[sudo: <prompt>] Password: `, menampilkan bintang untuk setiap karakter password, lalu menghapusnya dengan backspace. Sisa baris itu terbawa ke awal output **setiap** perintah sudo. Akibatnya, log yang sebenarnya tidak ada tetap tersimpan sebagai entri. Sekarang sisa baris prompt dibuang setelah password diketik (`PrivilegedCommandRunner::stripPromptRemainder`).
- **`/etc/shadow` di RHEL tidak diperiksa.** Di RHEL mode file ini `000`, dan `stat -c %a` mencetaknya sebagai `0`. Parser mensyaratkan 3 digit, jadi file ini dilewati. Sekarang mode 1 sampai 4 digit diterima.

Catatan lain dari scan (belum diubah):
- simgos: pengaturan MySQL **Not verified**, karena root tidak bisa login ke MySQL tanpa password. Perilaku ini memang yang diharapkan.
- simgos: rekomendasi "SSH Brute-Force Attack In Progress" muncul enam kali (satu per IP penyerang), dengan judul yang hanya berbeda di jumlah percobaan. Nama IP belum ditampilkan di judul.
- ~~Di RHEL, kolom lokasi log tetap menampilkan path Debian.~~ Sudah diperbaiki: label lokasi log kini mencantumkan path Debian dan RHEL (misalnya `/var/log/auth.log, /var/log/secure`).

## 22. Perbaikan lanjutan dan riwayat rekomendasi

- **Scan database dimatikan secara default.** Pengaturan `SCAN_DATABASES` (`monitoring.scan_databases`, default `false`). Saat mati, scan tidak membaca pengaturan MySQL/MariaDB, PostgreSQL, dan Redis, tidak menjalankan pengecekan database, dan tidak membaca log database. Rekomendasi database lama pindah ke riwayat sebagai "No longer detected" pada scan berikutnya. Isi `SCAN_DATABASES=true` di `.env` untuk menyalakannya lagi.
- **Peringatan "ran without root access" yang salah.** Muncul padahal sudo berhasil, karena hanya MySQL yang menolak login root (akun root MySQL berpassword). Sekarang halaman server menyebut akses root berhasil dan menjelaskan cara memberi scan akun MySQL read-only lewat `/root/.my.cnf`. Scanner membaca file itu secara eksplisit (`--defaults-extra-file`), karena sudo/su tidak selalu memakai HOME=/root.
- **Perintah perbaikan SSH** (PermitRootLogin, PasswordAuthentication) kini ditulis ke `/etc/ssh/sshd_config.d/00-server-hardening.conf`. Mengubah `sshd_config` saja kalah oleh drop-in `01-permitrootlogin.conf` bawaan installer RHEL 9.
- **Rekomendasi duplikat lama tidak pernah terhapus**, karena beberapa rekomendasi punya `rule_key` yang sama, misalnya peringatan brute-force SSH yang hanya beda angka. Sekarang semua rekomendasi yang tidak terdeteksi lagi dihapus.
- **Peringatan dari log** kini diberi label "Suggested Command (check before running)", ditambah catatan bahwa peringatan bertahan selama kejadiannya masih ada di log. Baris baru di kotak perintah juga ditampilkan.
- **Rekomendasi resolved disembunyikan** di halaman server, di balik tombol "Show / hide N resolved".
- **Tab Recommendation History** di halaman server: daftar rekomendasi yang di-Mark Resolved (dengan nama penggunanya), di-Reopen, atau tidak terdeteksi lagi oleh scan. Disimpan di tabel baru `recommendation_events`. Riwayat Mark Resolved yang sudah ada di audit log ikut dipindahkan saat migrasi.
- Label lokasi log mencantumkan path Debian dan RHEL. Label skor di Scan Activity ditulis lengkap (Performance, Security). Baris "Framework: Laravel 11" di footer dihapus.

---

## Cara menjalankan

Scan berjalan di **queue worker**, bukan di web server. Tanpa worker, scan tertahan di status *Queued*.

- Cara termudah: jalankan **`start-app.bat`**. Script ini menyalakan MariaDB, queue worker, scheduler, dan web server.
- Manual, di terminal terpisah:
  ```
  php artisan serve
  php artisan queue:work --timeout=660 --tries=1
  php artisan schedule:work
  ```
- Setelah mengubah kode PHP, worker harus di-restart (`php artisan queue:restart`), karena worker tidak memuat ulang kode.

## Hal yang belum diuji / belum dikerjakan

**Belum diuji di server sungguhan:**
- jalur `su` dengan PTY
- perintah perbaikan untuk RHEL
- tombol Cancel dan dialog progres di browser nyata (diuji lewat test PHP dan pemeriksaan sintaks JavaScript dengan Node)

**Sudah dikerjakan setelahnya:**
- Potongan skor dibatasi 30 poin per kategori (`MAX_DEDUCTION_PER_CATEGORY`), jadi satu area dengan banyak temuan tidak lagi menjatuhkan skor ke batas bawah. Perlu dicek ulang pada scan berikutnya di server sungguhan.
- Pengecekan "hidden file" dilewati untuk server block yang hanya reverse proxy (`proxy_pass` tanpa `root`/`alias`/`fastcgi_pass`).
- `README.md` diperbarui: Laravel 13, queue worker, scheduler, dan cara membuat akun admin.
- Test: 208 lulus.

**Rencana berikutnya:** semua item rencana sebelumnya sudah dikerjakan (bagian 16 sampai 19). Belum ada rencana baru.

**Belum diuji di server sungguhan (bagian 16 sampai 19):**
- perintah SSH baru untuk database, hardening, dan log sudah diuji di simgos dan bucket s3 (lihat bagian 21). Redis dan PostgreSQL belum diuji karena tidak terpasang di kedua server.
- perintah perbaikan baru untuk database, kernel, SSH, dan hardening (belum dijalankan di server mana pun)
- tampilan laporan cetak di browser dan hasil "Save as PDF"
- Migrasi `database_config` dan `hardening_config` sudah dijalankan di database lokal (23 November 2026).
