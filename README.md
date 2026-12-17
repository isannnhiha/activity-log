# SECURE ACTIVITY LOG

> **Integrity Monitoring Through Cryptographic Hash Chaining**

Aplikasi web pencatatan aktivitas pengguna dan deteksi manipulasi data berbasis **PHP Native 8+** dan **MySQL/MariaDB** menggunakan algoritma **SHA-256**, **Hash Chaining**, serta **HMAC-SHA-256** untuk autentikasi checkpoint.

---

## 1. Fitur Utama

- **Authentication & RBAC System**:
  - Login, Logout, Registrasi (dapat diaktifkan/nonaktifkan oleh Administrator), dan Ubah Password.
  - Password hashing menggunakan `password_hash()` (`PASSWORD_DEFAULT`) dan verifikasi `password_verify()`.
  - Regenerasi session ID (`session_regenerate_id(true)`), session timeout otomatis, CSRF protection, dan login rate limiting.
  - Dua role pengguna: **Administrator** dan **User**.
- **Centralized Activity Logger (`logActivity()`)**:
  - Mencatat aktivitas autentikasi (`LOGIN_SUCCESS`, `LOGIN_FAILED`, `LOGOUT`, `REGISTER`, `PASSWORD_CHANGE`), manajemen pengguna (`CREATE_USER`, `UPDATE_USER`, `DELETE_USER`, `CHANGE_ROLE`), sistem (`ACCESS_DASHBOARD`, `VIEW_ACTIVITY`, `EXPORT_REPORT`), dan keamanan (`INTEGRITY_CHECK`, `TAMPERING_DETECTED`, `UNAUTHORIZED_ACCESS`, `CREATE_CHECKPOINT`, `REVIEW_ALERT`).
  - Tidak pernah mencatat password, OTP, token, atau session ID.
- **Cryptographic Hash Engine & Hash Chaining**:
  - Serialisasi JSON kanonik yang konsisten dan deterministik.
  - Rumus: `H(n) = SHA256(CanonicalData(n) + H(n-1))` dengan `GENESIS_HASH` tetap (`64` karakter nol `0000...0000`).
  - Transaksi database InnoDB + row locking (`SELECT ... FOR UPDATE` pada `hash_chain_state`) + `UNIQUE` constraint pada `chain_seq`, `previous_hash`, dan `current_hash` untuk mencegah duplikasi urutan atau percabangan rantai saat aktivitas bersamaan.
  - Tabel `activity_logs` bersifat append-only (tidak ada fitur edit/hapus log).
- **Integrity Verification Engine**:
  - Memeriksa urutan log, `previous_hash`, penghitungan ulang `current_hash` dengan `hash_equals()`, serta memverifikasi checkpoint HMAC-SHA-256.
  - Mendeteksi perubahan deskripsi, `user_id`, tipe aktivitas, timestamp, IP address, user agent, penghapusan log, penyisipan log, perubahan urutan, maupun modifikasi hash.
  - Status pemeriksaan: `VALID`, `TAMPERED`, `CHAIN_BROKEN`, `CHECKPOINT_MISMATCH`, `UNKNOWN`.
  - Tidak pernah otomatis memperbaiki atau menimpa log yang rusak.
- **Checkpoint Security (HMAC-SHA-256)**:
  - Menandatangani posisi akhir rantai menggunakan `CHECKPOINT_HMAC_SECRET` yang diambil dari environment configuration (di luar source code dan database).
- **Interactive Cybersecurity Dashboard & Modules**:
  - Dashboard Admin dengan statistik aktual database dan grafik Chart.js.
  - Activity History (pencarian, filter user/jenis/tanggal, pagination, detail hash monospace).
  - Hash Chain Explorer (visualisasi node rantai berwarna Hijau/Merah/Kuning).
  - Security Alerts (deteksi otomatis + review alert tanpa mengubah log).
  - Audit Reports (berdasarkan verifikasi aktual, export **PDF** dan **CSV**).

---

## 2. Teknologi yang Digunakan

- **Backend**: PHP Native 8+ (PDO, Session, `hash()`, `hash_hmac()`, `hash_equals()`, `json_encode()`)
- **Database**: MySQL / MariaDB (InnoDB, utf8mb4)
- **Frontend**: HTML5, CSS3, JavaScript, Bootstrap 5, Bootstrap Icons, Chart.js
- **Server**: Apache + XAMPP

---

## 3. Persyaratan Instalasi

- XAMPP (PHP 8.0+ dengan ekstensi `pdo_mysql`, `json`, `mbstring`, `openssl`)
- MySQL 8.0+ atau MariaDB 10.4+
- Web Browser modern

---

## 4. Cara Menjalankan XAMPP & Setup Database

1. Jalankan **XAMPP Control Panel**.
2. Start modul **Apache** dan **MySQL**.
3. Buka phpMyAdmin melalui browser di `http://localhost/phpmyadmin`.
4. Klik tab **Import** (atau buat database bernama `secure_activity_log` terlebih dahulu), lalu pilih file:
   ```
   database/secure_activity_log.sql
   ```
5. Klik **Go / Import** untuk membuat seluruh tabel (`users`, `hash_chain_state`, `activity_logs`, `integrity_checkpoints`, `verification_reports`, `security_alerts`, `login_attempts`, `app_settings`).

---

## 5. Cara Konfigurasi Environment & Secret Key

Aplikasi ini **tidak menyimpan secret key di source code atau database**.

### Langkah Konfigurasi yang Direkomendasikan (Di Luar Document Root):

1. Buat direktori rahasia di luar folder `htdocs`, misalnya:
   ```
   E:\xampp\secrets\
   ```
2. Salin `.env.example` ke `E:\xampp\secrets\secure_activity_log.env`.
3. Generate kunci HMAC-SHA-256 acak 64 karakter hex dengan PHP CLI:
   ```bash
   php -r "echo bin2hex(random_bytes(32)) . PHP_EOL;"
   ```
4. Masukkan hasil generate ke `CHECKPOINT_HMAC_SECRET=` pada file `E:\xampp\secrets\secure_activity_log.env`, serta sesuaikan konfigurasi database (`DB_HOST`, `DB_NAME`, `DB_USER`, `DB_PASS`).
5. Untuk pengembangan lokal sementara, Anda juga dapat menyalin `.env.example` menjadi `.env` di root proyek (file `.env` sudah diblokir oleh `.htaccess` dan diabaikan oleh `.gitignore`). Untuk produksi, selalu simpan secret key di environment OS/Apache atau di luar document root.

---

## 6. Menjalankan Aplikasi & Pembuatan Administrator Awal

1. Buka browser dan akses:
   ```
   http://localhost/ksiber/
   ```
2. Karena tidak ada kredensial bawaan yang ditanam di kode sumber, saat pertama kali dijalankan aplikasi akan mengarahkan Anda secara otomatis ke halaman **Initial Administrator Bootstrap** (`auth/setup.php`).
3. Isi nama lengkap, username, email, dan password kuat (minimal 8 karakter dengan huruf besar, huruf kecil, dan angka).
4. Setelah Administrator pertama dibuat, `auth/setup.php` otomatis terkunci permanen.
5. Alternatif melalui CLI:
   ```bash
   php database/seed_admin.php <username> <email> "<Nama Lengkap>"
   ```

---

## 7. Penjelasan Mekanisme Kriptografi

### A. SHA-256 & Canonical Data
Sebelum di-hash, field log penting dinormalisasi dalam urutan tetap (`id`, `chain_seq`, `user_id`, `activity_type`, `description`, `ip_address`, `user_agent`, `created_at`, `previous_hash`) menggunakan `json_encode()` dengan flag `JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR`. Nilai `current_hash` tidak pernah dimasukkan ke payload input.

### B. Hash Chaining
Log pertama menggunakan `GENESIS_HASH` (`0000000000000000000000000000000000000000000000000000000000000000`). Setiap log ke-`n` menghitung:

```
H(n) = SHA256(CanonicalJSON(n) + H(n-1))
```

Setiap penambahan log dikunci dengan transaksi InnoDB (`SELECT ... FOR UPDATE` pada `hash_chain_state`) dan dilindungi `UNIQUE` constraint pada `chain_seq` dan `previous_hash`, sehingga dua request bersamaan tidak pernah menghasilkan rantai bercabang.

### C. Checkpoint Security (HMAC-SHA-256)
Jika penyerang memiliki akses langsung ke database dan menghitung ulang seluruh rantai hash dari log #1 hingga terakhir, rantai internal bisa terlihat konsisten. Untuk mencegah serangan ini, Administrator membuat **Checkpoint** yang menandatangani `(last_log_id, last_chain_seq, last_chain_hash, total_logs, created_at)` dengan **HMAC-SHA-256** menggunakan `CHECKPOINT_HMAC_SECRET` yang berada di luar database.

> **Catatan Keterbatasan**: Keamanan checkpoint bergantung pada kerahasiaan `CHECKPOINT_HMAC_SECRET` di luar document root/database dan penyimpanan salinan checkpoint secara independen (misalnya `CHECKPOINT_BACKUP_DIR` pada storage terpisah). Jika tabel `integrity_checkpoints` hanya berada di database yang sama tanpa backup eksternal, penyerang dengan akses penuh ke database tetap dapat menghapus seluruh baris checkpoint (meski tidak dapat memalsukan signature HMAC yang valid).

---

## 8. Cara Menjalankan Integrity Verification & Pengujian Manipulasi

1. Login sebagai **Administrator**.
2. Buka menu **Integrity Check** atau klik tombol **Run Integrity Check** di topbar.
3. Sistem akan memverifikasi seluruh log dari `GENESIS_HASH`, membandingkan hash menggunakan `hash_equals()`, serta memeriksa checkpoint terakhir.
4. Untuk menguji deteksi manipulasi secara manual (simulasi serangan):
   - Buka phpMyAdmin -> tabel `activity_logs`.
   - Ubah kolom `description` atau `user_id` pada salah satu baris (atau hapus satu baris tengah).
   - Jalankan kembali **Run Integrity Check** di dashboard Admin.
   - Sistem akan langsung mendeteksi status `TAMPERED` atau `CHAIN_BROKEN`, menampilkan ID log bermasalah beserta perbandingan stored hash vs computed hash, mencatat `TAMPERING_DETECTED`, dan membuat `security_alerts` berstatus `CRITICAL`.
   - Periksa juga **Hash Chain Explorer** untuk melihat node berwarna merah pada titik manipulasi.

---

## 9. Menjalankan Pengujian Otomatis

Pastikan MySQL aktif, lalu jalankan test suite CLI:

```bash
php tests/run_tests.php
```

Test suite mencakup:
- **A. Functional Testing**: Registrasi, login gagal/berhasil, pencatatan aktivitas, logout.
- **B. Hash Testing**: Digest SHA-256 presisi, `GENESIS_HASH`, chaining berurutan, efek avalanche.
- **C. Integrity Testing**: Log normal, modifikasi `description`, `user_id`, penghapusan log, penyisipan log palsu, modifikasi `current_hash`, modifikasi `previous_hash`, penukaran urutan log.
- **D. Checkpoint Testing**: Checkpoint valid, secret key salah, checkpoint dimodifikasi, deteksi penulisan ulang seluruh rantai.
- **E. Concurrency Testing**: 4 proses PHP paralel (`concurrency_worker.php`) menulis log secara bersamaan dan memverifikasi tidak ada duplikasi `chain_seq` maupun rantai terputus.
