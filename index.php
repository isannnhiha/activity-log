<?php
declare(strict_types=1);

require_once __DIR__ . '/config/app.php';
require_once __DIR__ . '/core/helpers.php';
require_once __DIR__ . '/core/Auth.php';

setSecurityHeaders();
initSecureSession();

try {
    $auth = new Auth();
    if (!$auth->hasAnyAdmin()) {
        redirect('auth/setup.php');
    }

    $user = $auth->currentUser();
    if ($user !== null) {
        if ($user['role'] === 'admin') {
            redirect('admin/dashboard.php');
        }
        redirect('user/dashboard.php');
    }

    redirect('auth/login.php');
} catch (Throwable $e) {
    $appConfig = require __DIR__ . '/config/app.php';
    http_response_code(503);
    ?>
    <!DOCTYPE html>
    <html lang="id" data-bs-theme="dark">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>Database Setup Required — <?= e($appConfig['name']) ?></title>
        <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
        <link href="<?= e(url('assets/css/style.css')) ?>" rel="stylesheet">
    </head>
    <body class="auth-page">
        <div class="cyber-card auth-card" style="max-width: 580px;">
            <div class="d-flex align-items-center gap-3 mb-3">
                <img src="<?= e(url('assets/img/logo.svg')) ?>" width="46" height="46" alt="Logo">
                <div>
                    <h4 class="mb-0 fw-bold text-white"><?= e($appConfig['name']) ?></h4>
                    <small class="text-info"><?= e($appConfig['tagline']) ?></small>
                </div>
            </div>
            <div class="alert alert-danger border-0">
                <strong>Koneksi Database Belum Siap</strong>
                <p class="mb-0 mt-1 small">Pastikan MySQL di XAMPP sudah berjalan dan file <code>database/secure_activity_log.sql</code> sudah diimpor ke database <code>secure_activity_log</code>.</p>
            </div>
            <?php if ($appConfig['debug']): ?>
                <pre class="hash-box text-danger small"><?= e($e->getMessage()) ?></pre>
            <?php endif; ?>
            <p class="text-muted small mb-0">Periksa konfigurasi <code>.env</code> atau file environment eksternal Anda, lalu muat ulang halaman ini.</p>
        </div>
    </body>
    </html>
    <?php
}
