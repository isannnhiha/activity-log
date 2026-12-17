<?php
declare(strict_types=1);

require_once dirname(__DIR__) . '/config/app.php';
require_once dirname(__DIR__) . '/core/helpers.php';
require_once dirname(__DIR__) . '/core/Auth.php';

setSecurityHeaders();
initSecureSession();

$appConfig = require dirname(__DIR__) . '/config/app.php';
$auth = new Auth();

if (!$auth->hasAnyAdmin()) {
    redirect('auth/setup.php');
}

if ($auth->isAuthenticated()) {
    $user = $auth->currentUser();
    redirect($user['role'] === 'admin' ? 'admin/dashboard.php' : 'user/dashboard.php');
}

$registrationEnabled = $auth->isRegistrationEnabled();
$error = '';
$form = ['username' => '', 'email' => '', 'full_name' => ''];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    requireCsrf();
    if (!$registrationEnabled) {
        $error = 'Registrasi pengguna baru saat ini dinonaktifkan oleh Administrator.';
    } else {
        $form['username'] = trim((string) ($_POST['username'] ?? ''));
        $form['email'] = trim((string) ($_POST['email'] ?? ''));
        $form['full_name'] = trim((string) ($_POST['full_name'] ?? ''));

        $result = $auth->register([
            'username' => $form['username'],
            'email' => $form['email'],
            'full_name' => $form['full_name'],
            'password' => (string) ($_POST['password'] ?? ''),
            'confirm_password' => (string) ($_POST['confirm_password'] ?? ''),
        ], 'user');

        if ($result['success']) {
            setFlash('success', 'Registrasi berhasil. Silakan login dengan akun baru Anda.');
            redirect('auth/login.php');
        }
        $error = $result['message'];
    }
}
?>
<!DOCTYPE html>
<html lang="id" data-bs-theme="dark">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Register — <?= e($appConfig['name']) ?></title>
    <link rel="icon" type="image/svg+xml" href="<?= e(url('assets/img/logo.svg')) ?>">
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
    <link href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css" rel="stylesheet">
    <link href="<?= e(url('assets/css/style.css')) ?>" rel="stylesheet">
</head>
<body class="auth-page">
    <div class="cyber-card auth-card" style="max-width: 490px;">
        <div class="text-center mb-4">
            <img src="<?= e(url('assets/img/logo.svg')) ?>" alt="Logo" width="52" height="52" class="mb-2">
            <h4 class="fw-bold text-white mb-1">Registrasi Pengguna</h4>
            <p class="text-info small mb-0"><?= e($appConfig['name']) ?></p>
        </div>

        <?php if (!$registrationEnabled): ?>
            <div class="alert alert-warning border-0 small">
                <i class="bi bi-lock me-1"></i>
                Registrasi mandiri saat ini dinonaktifkan oleh Administrator. Hubungi Administrator untuk pembuatan akun.
            </div>
            <a href="<?= e(url('auth/login.php')) ?>" class="btn btn-outline-info w-100">Kembali ke Login</a>
        <?php else: ?>
            <?php if ($error !== ''): ?>
                <div class="alert alert-danger border-0 small"><?= e($error) ?></div>
            <?php endif; ?>

            <form method="post" novalidate>
                <?= csrfField() ?>
                <div class="mb-3">
                    <label class="form-label small text-muted">Nama Lengkap</label>
                    <input type="text" name="full_name" class="form-control" value="<?= e($form['full_name']) ?>" required>
                </div>
                <div class="mb-3">
                    <label class="form-label small text-muted">Username</label>
                    <input type="text" name="username" class="form-control" value="<?= e($form['username']) ?>" required>
                </div>
                <div class="mb-3">
                    <label class="form-label small text-muted">Email</label>
                    <input type="email" name="email" class="form-control" value="<?= e($form['email']) ?>" required>
                </div>
                <div class="mb-3">
                    <label class="form-label small text-muted">Password (min 8 karakter, huruf besar, kecil, angka)</label>
                    <input type="password" name="password" class="form-control" required autocomplete="new-password">
                </div>
                <div class="mb-4">
                    <label class="form-label small text-muted">Konfirmasi Password</label>
                    <input type="password" name="confirm_password" class="form-control" required autocomplete="new-password">
                </div>
                <button type="submit" class="btn btn-primary w-100 fw-semibold">
                    <i class="bi bi-person-plus me-1"></i> Daftar Akun
                </button>
            </form>
            <div class="text-center mt-3 small text-muted">
                Sudah punya akun? <a href="<?= e(url('auth/login.php')) ?>" class="text-info text-decoration-none">Login</a>
            </div>
        <?php endif; ?>
    </div>
</body>
</html>
