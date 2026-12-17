<?php
declare(strict_types=1);

require_once dirname(__DIR__) . '/middleware/auth.php';

$pageTitle = 'Change Password';
$activeMenu = 'password';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    requireCsrf();
    $res = $auth->changePassword(
        (int) $currentUser['id'],
        (string) ($_POST['current_password'] ?? ''),
        (string) ($_POST['new_password'] ?? ''),
        (string) ($_POST['confirm_password'] ?? '')
    );
    setFlash($res['success'] ? 'success' : 'danger', $res['message']);
    redirect('auth/change-password.php');
}

require dirname(__DIR__) . '/partials/layout_start.php';
?>

<div class="row justify-content-center">
    <div class="col-lg-6">
        <div class="cyber-card p-4">
            <h5 class="fw-semibold text-white mb-1"><i class="bi bi-shield-lock text-info me-2"></i>Ubah Password Akun</h5>
            <p class="text-muted small mb-4">Setiap perubahan password dicatat ke dalam Hash Chain tanpa menyimpan kredensial sensitif.</p>

            <form method="post" novalidate>
                <?= csrfField() ?>
                <div class="mb-3">
                    <label class="form-label small text-muted">Password Saat Ini</label>
                    <input type="password" name="current_password" class="form-control" required autocomplete="current-password">
                </div>
                <div class="mb-3">
                    <label class="form-label small text-muted">Password Baru (min 8 karakter, huruf besar, huruf kecil, angka)</label>
                    <input type="password" name="new_password" class="form-control" required autocomplete="new-password">
                </div>
                <div class="mb-4">
                    <label class="form-label small text-muted">Konfirmasi Password Baru</label>
                    <input type="password" name="confirm_password" class="form-control" required autocomplete="new-password">
                </div>
                <button type="submit" class="btn btn-primary">
                    <i class="bi bi-check2-circle me-1"></i> Simpan Password Baru
                </button>
            </form>
        </div>
    </div>
</div>

<?php require dirname(__DIR__) . '/partials/layout_end.php'; ?>
