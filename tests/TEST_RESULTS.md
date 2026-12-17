# Dokumentasi Hasil Pengujian — SECURE ACTIVITY LOG

Pengujian dijalankan pada lingkungan PHP `8.2.12` dan MariaDB `10.4.32` (InnoDB) menggunakan dua suite otomatis:
1. `tests/run_tests.php` — Pengujian unit, kriptografi, integritas, checkpoint, dan concurrency (27 kasus uji).
2. `tests/http_smoke_test.php` — Pengujian end-to-end HTTP penuh terhadap server PHP (22 kasus uji).

---

## 1. Hasil Suite Utama (`php tests/run_tests.php`)

**Ringkasan: 27 PASSED, 0 FAILED**

### A. Functional Testing
- `A1.` Initial administrator registration succeeds — **PASS**
- `A2.` Standard user registration succeeds — **PASS**
- `A3.` Invalid password login is rejected and logged — **PASS**
- `A4.` Valid user login succeeds — **PASS**
- `A5.` Activity recording generates valid 64-char SHA-256 hash — **PASS**
- `A6.` Logout records LOGOUT event — **PASS**

### B. Hash Testing
- `B1.` HashEngine produces exact expected SHA-256 digest — **PASS**
- `B2.` First log uses `GENESIS_HASH` as `previous_hash` — **PASS**
- `B3.` Second log uses `log1` `current_hash` as `previous_hash` — **PASS**
- `B4.` Hash changes completely when payload data changes — **PASS**

### C. Integrity Testing (Tamper Detection)
- `C1.` Clean chain verifies as `VALID` — **PASS**
- `C2.` Modified `description` detected as `TAMPERED` — **PASS**
- `C3.` Modified `user_id` detected as `TAMPERED` — **PASS**
- `C4.` Deleted middle log detected as `CHAIN_BROKEN` — **PASS**
- `C5.` Inserted forged log detected as `CHAIN_BROKEN` — **PASS**
- `C6.` Modified `current_hash` detected — **PASS**
- `C7.` Modified `previous_hash` detected as `CHAIN_BROKEN` — **PASS**
- `C8.` Reordered log sequence detected as `CHAIN_BROKEN` — **PASS**

### D. Checkpoint Testing (HMAC-SHA-256)
- `D1a.` Checkpoint created with HMAC-SHA-256 — **PASS**
- `D1b.` Valid checkpoint verifies as `VALID` — **PASS**
- `D2.` Checkpoint fails verification when secret key is wrong — **PASS**
- `D3.` Modified checkpoint record detected as `MISMATCH` — **PASS**
- `D4.` Full chain rewrite detected by trusted checkpoint as `CHECKPOINT_MISMATCH` — **PASS**

### E. Concurrency Testing
- `E1.` Parallel worker processes (4 proses PHP paralel × 8 log) completed without database lock errors — **PASS**
- `E2.` All 32 concurrent logs recorded with zero dropped entries — **PASS**
- `E3.` Zero duplicate `chain_seq` positions under concurrent writes — **PASS**
- `E4.` Entire concurrently-appended hash chain verifies as `VALID` with no breaks — **PASS**

---

## 2. Hasil HTTP End-to-End Smoke Test (`php tests/http_smoke_test.php`)

**Ringkasan: 22 PASSED, 0 FAILED**

- `H1.` Root (`index.php`) redirects to `auth/setup.php` when uninitialized — **PASS**
- `H2.` Setup page renders with CSRF token — **PASS**
- `H3.` Initial admin setup succeeds and redirects to `auth/login.php` — **PASS**
- `H4.` Admin login succeeds and redirects to `admin/dashboard.php` — **PASS**
- `H5.` All admin & account endpoints return HTTP 200 with zero PHP errors (`dashboard`, `activities`, `activity-detail`, `hash-explorer`, `integrity-check`, `checkpoints`, `alerts`, `reports`, `users`, `change-password`) — **PASS**
- `H6.` Checkpoint creation POST succeeds — **PASS**
- `H7.` Integrity check POST renders `VALID` result — **PASS**
- `H8.` Audit Report PDF export returns valid `%PDF-1.4` binary — **PASS**
- `H9.` Audit Report CSV export returns valid CSV — **PASS**
- `H10.` Standard user login redirects to `user/dashboard.php` — **PASS**
- `H11.` `user/dashboard.php` renders HTTP 200 — **PASS**
- `H12.` `user/activities.php` renders HTTP 200 — **PASS**
- `H13.` Standard user blocked from `admin/dashboard.php` (RBAC enforcement) — **PASS**
