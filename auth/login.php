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

$error = '';
$identifier = '';
$registrationEnabled = $auth->isRegistrationEnabled();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    requireCsrf();
    $identifier = trim((string) ($_POST['identifier'] ?? ''));
    $password = (string) ($_POST['password'] ?? '');

    $result = $auth->login($identifier, $password);
    if ($result['success']) {
        $role = $result['user']['role'] ?? 'user';
        redirect($role === 'admin' ? 'admin/dashboard.php' : 'user/dashboard.php');
    }
    $error = $result['message'];
}

$flashes = getFlashes();
?>
<!DOCTYPE html>
<html lang="id" data-bs-theme="dark">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Login — <?= e($appConfig['name']) ?></title>
    <link rel="icon" type="image/svg+xml" href="<?= e(url('assets/img/logo.svg')) ?>">
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
    <link href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css" rel="stylesheet">
    <link href="<?= e(url('assets/css/style.css')) ?>" rel="stylesheet">
</head>
<body class="auth-page">
    <div class="cyber-card auth-card">
        <div class="text-center mb-4">
            <img src="<?= e(url('assets/img/logo.svg')) ?>" alt="Logo" width="58" height="58" class="mb-2">
            <h4 class="fw-bold text-white mb-1"><?= e($appConfig['name']) ?></h4>
            <p class="text-info small mb-0"><?= e($appConfig['tagline']) ?></p>
        </div>

        <?php foreach ($flashes as $flash): ?>
            <div class="alert alert-<?= e($flash['type'] === 'error' ? 'danger' : $flash['type']) ?> border-0 small">
                <?= e($flash['message']) ?>
            </div>
        <?php endforeach; ?>

        <?php if ($error !== ''): ?>
            <div class="alert alert-danger border-0 small">
                <i class="bi bi-exclamation-octagon me-1"></i> <?= e($error) ?>
            </div>
        <?php endif; ?>

        <form method="post" novalidate>
            <?= csrfField() ?>
            <div class="mb-3">
                <label class="form-label small text-muted">Username atau Email</label>
                <div class="input-group">
                    <span class="input-group-text bg-dark border-secondary border-opacity-25 text-info"><i class="bi bi-person"></i></span>
                    <input type="text" name="identifier" class="form-control" value="<?= e($identifier) ?>" required autofocus placeholder="Masukkan username atau email">
                </div>
            </div>
            <div class="mb-4">
                <label class="form-label small text-muted">Password</label>
                <div class="input-group">
                    <span class="input-group-text bg-dark border-secondary border-opacity-25 text-info"><i class="bi bi-key"></i></span>
                    <input type="password" name="password" class="form-control" required autocomplete="current-password" placeholder="Masukkan password">
                </div>
            </div>
            <button type="submit" class="btn btn-primary w-100 fw-semibold py-2">
                <i class="bi bi-box-arrow-in-right me-1"></i> Masuk ke Sistem
            </button>
        </form>

        <?php if ($registrationEnabled): ?>
            <div class="text-center mt-4 pt-3 border-top border-secondary border-opacity-25 small text-muted">
                Belum punya akun? <a href="<?= e(url('auth/register.php')) ?>" class="text-info text-decoration-none">Daftar Sekarang</a>
            </div>
        <?php else: ?>
            <div class="text-center mt-4 pt-3 border-top border-secondary border-opacity-25 small text-muted">
                <i class="bi bi-shield-check text-success me-1"></i> Registrasi publik dinonaktifkan oleh Administrator
            </div>
        <?php endif; ?>
    </div>
</body>
</html>
