<?php
declare(strict_types=1);

require_once dirname(__DIR__) . '/middleware/admin.php';
require_once dirname(__DIR__) . '/core/Database.php';
require_once dirname(__DIR__) . '/core/ActivityLogger.php';

$pageTitle = 'User Management';
$activeMenu = 'users';

$pdo = Database::getConnection();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    requireCsrf();
    $action = (string) ($_POST['action'] ?? '');

    if ($action === 'toggle_registration') {
        $enabled = ($_POST['allow_registration'] ?? '0') === '1';
        $auth->setRegistrationEnabled($enabled, (int) $currentUser['id']);
        logActivity(
            ActivityLogger::TYPE_UPDATE_USER,
            sprintf('Administrator "%s" %s public registration', $currentUser['username'], $enabled ? 'enabled' : 'disabled'),
            (int) $currentUser['id'],
            $pdo,
            false
        );
        setFlash('success', 'Pengaturan registrasi publik diperbarui.');
        redirect('admin/users.php');
    }

    if ($action === 'create_user') {
        $role = in_array($_POST['role'] ?? '', ['admin', 'user'], true) ? (string) $_POST['role'] : 'user';
        $res = $auth->register([
            'username' => (string) ($_POST['username'] ?? ''),
            'email' => (string) ($_POST['email'] ?? ''),
            'full_name' => (string) ($_POST['full_name'] ?? ''),
            'password' => (string) ($_POST['password'] ?? ''),
            'confirm_password' => (string) ($_POST['password'] ?? ''),
        ], $role, (int) $currentUser['id'], ActivityLogger::TYPE_CREATE_USER);

        setFlash($res['success'] ? 'success' : 'danger', $res['message']);
        redirect('admin/users.php');
    }

    if ($action === 'update_user') {
        $targetId = (int) ($_POST['user_id'] ?? 0);
        $fullName = trim((string) ($_POST['full_name'] ?? ''));
        $email = strtolower(trim((string) ($_POST['email'] ?? '')));
        $newStatus = in_array($_POST['status'] ?? '', ['active', 'inactive'], true) ? (string) $_POST['status'] : 'active';
        $newRole = in_array($_POST['role'] ?? '', ['admin', 'user'], true) ? (string) $_POST['role'] : 'user';

        $stmtTarget = $pdo->prepare("SELECT * FROM users WHERE id = :id AND status != 'deleted' LIMIT 1");
        $stmtTarget->execute([':id' => $targetId]);
        $target = $stmtTarget->fetch();

        if (!$target) {
            setFlash('danger', 'Pengguna tidak ditemukan.');
            redirect('admin/users.php');
        }
        if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
            setFlash('danger', 'Email tidak valid.');
            redirect('admin/users.php');
        }
        if (mb_strlen($fullName) < 2 || mb_strlen($fullName) > 100) {
            setFlash('danger', 'Nama lengkap harus 2-100 karakter.');
            redirect('admin/users.php');
        }

        // Prevent removing the last active administrator
        if ($target['role'] === 'admin' && ($newRole !== 'admin' || $newStatus !== 'active')) {
            $activeAdminCount = (int) $pdo->query("SELECT COUNT(*) FROM users WHERE role = 'admin' AND status = 'active'")->fetchColumn();
            if ($activeAdminCount <= 1) {
                setFlash('danger', 'Tidak dapat menonaktifkan atau menurunkan role satu-satunya Administrator aktif.');
                redirect('admin/users.php');
            }
        }

        $dup = $pdo->prepare('SELECT id FROM users WHERE email = :email AND id != :id LIMIT 1');
        $dup->execute([':email' => $email, ':id' => $targetId]);
        if ($dup->fetch()) {
            setFlash('danger', 'Email sudah digunakan oleh pengguna lain.');
            redirect('admin/users.php');
        }

        $upd = $pdo->prepare('UPDATE users SET full_name = :fn, email = :em, status = :st, role = :rl WHERE id = :id');
        $upd->execute([
            ':fn' => $fullName,
            ':em' => $email,
            ':st' => $newStatus,
            ':rl' => $newRole,
            ':id' => $targetId,
        ]);

        if ($target['role'] !== $newRole) {
            logActivity(
                ActivityLogger::TYPE_CHANGE_ROLE,
                sprintf('Changed role of user "%s" (ID #%d) from "%s" to "%s"', $target['username'], $targetId, $target['role'], $newRole),
                (int) $currentUser['id'],
                $pdo,
                false
            );
        }

        logActivity(
            ActivityLogger::TYPE_UPDATE_USER,
            sprintf('Updated user "%s" (ID #%d), status=%s', $target['username'], $targetId, $newStatus),
            (int) $currentUser['id'],
            $pdo,
            false
        );

        setFlash('success', 'Data pengguna berhasil diperbarui.');
        redirect('admin/users.php');
    }

    if ($action === 'delete_user') {
        $targetId = (int) ($_POST['user_id'] ?? 0);
        if ($targetId === (int) $currentUser['id']) {
            setFlash('danger', 'Anda tidak dapat menghapus akun Anda sendiri.');
            redirect('admin/users.php');
        }

        $stmtTarget = $pdo->prepare("SELECT * FROM users WHERE id = :id AND status != 'deleted' LIMIT 1");
        $stmtTarget->execute([':id' => $targetId]);
        $target = $stmtTarget->fetch();

        if (!$target) {
            setFlash('danger', 'Pengguna tidak ditemukan.');
            redirect('admin/users.php');
        }

        if ($target['role'] === 'admin') {
            $activeAdminCount = (int) $pdo->query("SELECT COUNT(*) FROM users WHERE role = 'admin' AND status = 'active'")->fetchColumn();
            if ($activeAdminCount <= 1) {
                setFlash('danger', 'Tidak dapat menghapus satu-satunya Administrator aktif.');
                redirect('admin/users.php');
            }
        }

        // Soft delete preserves immutable user_id references in activity_logs
        $del = $pdo->prepare("UPDATE users SET status = 'deleted' WHERE id = :id");
        $del->execute([':id' => $targetId]);

        logActivity(
            ActivityLogger::TYPE_DELETE_USER,
            sprintf('Soft-deleted user "%s" (ID #%d) while preserving historical activity_logs integrity', $target['username'], $targetId),
            (int) $currentUser['id'],
            $pdo,
            false
        );

        setFlash('success', sprintf('Pengguna "%s" dinonaktifkan/dihapus secara aman tanpa merusak rantai log historis.', $target['username']));
        redirect('admin/users.php');
    }
}

$registrationEnabled = $auth->isRegistrationEnabled();
$users = $pdo->query(
    "SELECT u.*, (SELECT COUNT(*) FROM activity_logs al WHERE al.user_id = u.id) AS activity_count
     FROM users u
     WHERE u.status != 'deleted'
     ORDER BY u.id ASC"
)->fetchAll();

require dirname(__DIR__) . '/partials/layout_start.php';
?>

<div class="row g-3 mb-4">
    <div class="col-lg-6">
        <div class="cyber-card p-3 h-100 d-flex justify-content-between align-items-center gap-3">
            <div>
                <h6 class="fw-semibold text-white mb-1"><i class="bi bi-person-plus text-info me-2"></i>Registrasi Publik</h6>
                <div class="small text-muted">
                    Status saat ini:
                    <strong class="<?= $registrationEnabled ? 'text-success' : 'text-warning' ?>">
                        <?= $registrationEnabled ? 'AKTIF (Publik dapat mendaftar)' : 'NONAKTIF (Hanya Admin dapat membuat akun)' ?>
                    </strong>
                </div>
            </div>
            <form method="post">
                <?= csrfField() ?>
                <input type="hidden" name="action" value="toggle_registration">
                <input type="hidden" name="allow_registration" value="<?= $registrationEnabled ? '0' : '1' ?>">
                <button type="submit" class="btn btn-sm <?= $registrationEnabled ? 'btn-outline-warning' : 'btn-outline-success' ?>">
                    <?= $registrationEnabled ? 'Nonaktifkan' : 'Aktifkan' ?>
                </button>
            </form>
        </div>
    </div>
    <div class="col-lg-6">
        <div class="cyber-card p-3 h-100 d-flex justify-content-between align-items-center gap-3">
            <div>
                <h6 class="fw-semibold text-white mb-1"><i class="bi bi-people text-info me-2"></i>Tambah Pengguna Baru</h6>
                <div class="small text-muted">Buat akun Administrator atau User dengan hash password aman.</div>
            </div>
            <button type="button" class="btn btn-primary btn-sm" data-bs-toggle="modal" data-bs-target="#createUserModal">
                <i class="bi bi-plus-lg me-1"></i> Tambah User
            </button>
        </div>
    </div>
</div>

<div class="cyber-card p-3">
    <div class="table-responsive">
        <table class="table table-cyber table-hover">
            <thead>
                <tr>
                    <th>ID</th>
                    <th>Username</th>
                    <th>Nama Lengkap</th>
                    <th>Email</th>
                    <th>Role</th>
                    <th>Status</th>
                    <th>Logs</th>
                    <th>Last Login</th>
                    <th>Aksi</th>
                </tr>
            </thead>
            <tbody>
                <?php foreach ($users as $u): ?>
                    <tr>
                        <td class="font-mono">#<?= (int) $u['id'] ?></td>
                        <td class="fw-semibold text-white">@<?= e($u['username']) ?></td>
                        <td><?= e($u['full_name']) ?></td>
                        <td class="small text-muted"><?= e($u['email']) ?></td>
                        <td>
                            <span class="badge <?= $u['role'] === 'admin' ? 'bg-primary' : 'bg-secondary' ?>">
                                <?= $u['role'] === 'admin' ? 'Administrator' : 'User' ?>
                            </span>
                        </td>
                        <td>
                            <span class="badge <?= $u['status'] === 'active' ? 'badge-status-valid' : 'badge-status-pending' ?>">
                                <?= e(strtoupper($u['status'])) ?>
                            </span>
                        </td>
                        <td class="font-mono"><?= (int) $u['activity_count'] ?></td>
                        <td class="small text-muted"><?= e(formatDateTime($u['last_login_at'])) ?></td>
                        <td class="d-flex gap-1">
                            <button type="button"
                                    class="btn btn-sm btn-outline-info"
                                    data-bs-toggle="modal"
                                    data-bs-target="#editUserModal"
                                    data-uid="<?= (int) $u['id'] ?>"
                                    data-username="<?= e($u['username']) ?>"
                                    data-fullname="<?= e($u['full_name']) ?>"
                                    data-email="<?= e($u['email']) ?>"
                                    data-role="<?= e($u['role']) ?>"
                                    data-status="<?= e($u['status']) ?>">
                                Edit
                            </button>
                            <?php if ((int) $u['id'] !== (int) $currentUser['id']): ?>
                                <form method="post" onsubmit="return confirm('Hapus/nonaktifkan pengguna ini? Riwayat log aktivitas tetap dipertahankan demi integritas hash.');">
                                    <?= csrfField() ?>
                                    <input type="hidden" name="action" value="delete_user">
                                    <input type="hidden" name="user_id" value="<?= (int) $u['id'] ?>">
                                    <button type="submit" class="btn btn-sm btn-outline-danger">Hapus</button>
                                </form>
                            <?php endif; ?>
                        </td>
                    </tr>
                <?php endforeach; ?>
            </tbody>
        </table>
    </div>
</div>

<!-- Create User Modal -->
<div class="modal fade" id="createUserModal" tabindex="-1" aria-hidden="true">
    <div class="modal-dialog modal-dialog-centered">
        <form method="post" class="modal-content">
            <?= csrfField() ?>
            <input type="hidden" name="action" value="create_user">
            <div class="modal-header">
                <h5 class="modal-title">Tambah Pengguna Baru</h5>
                <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button>
            </div>
            <div class="modal-body">
                <div class="mb-3">
                    <label class="form-label small text-muted">Nama Lengkap</label>
                    <input type="text" name="full_name" class="form-control" required>
                </div>
                <div class="mb-3">
                    <label class="form-label small text-muted">Username</label>
                    <input type="text" name="username" class="form-control" required>
                </div>
                <div class="mb-3">
                    <label class="form-label small text-muted">Email</label>
                    <input type="email" name="email" class="form-control" required>
                </div>
                <div class="mb-3">
                    <label class="form-label small text-muted">Role</label>
                    <select name="role" class="form-select">
                        <option value="user">User</option>
                        <option value="admin">Administrator</option>
                    </select>
                </div>
                <div class="mb-0">
                    <label class="form-label small text-muted">Password (min 8 karakter, huruf besar, kecil, angka)</label>
                    <input type="password" name="password" class="form-control" required autocomplete="new-password">
                </div>
            </div>
            <div class="modal-footer">
                <button type="button" class="btn btn-outline-secondary" data-bs-dismiss="modal">Batal</button>
                <button type="submit" class="btn btn-primary">Buat Pengguna</button>
            </div>
        </form>
    </div>
</div>

<!-- Edit User Modal -->
<div class="modal fade" id="editUserModal" tabindex="-1" aria-hidden="true">
    <div class="modal-dialog modal-dialog-centered">
        <form method="post" class="modal-content">
            <?= csrfField() ?>
            <input type="hidden" name="action" value="update_user">
            <input type="hidden" name="user_id" id="editUid">
            <div class="modal-header">
                <h5 class="modal-title">Edit Pengguna <span id="editUname" class="text-info"></span></h5>
                <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button>
            </div>
            <div class="modal-body">
                <div class="mb-3">
                    <label class="form-label small text-muted">Nama Lengkap</label>
                    <input type="text" name="full_name" id="editFullname" class="form-control" required>
                </div>
                <div class="mb-3">
                    <label class="form-label small text-muted">Email</label>
                    <input type="email" name="email" id="editEmail" class="form-control" required>
                </div>
                <div class="mb-3">
                    <label class="form-label small text-muted">Role</label>
                    <select name="role" id="editRole" class="form-select">
                        <option value="user">User</option>
                        <option value="admin">Administrator</option>
                    </select>
                </div>
                <div class="mb-0">
                    <label class="form-label small text-muted">Status</label>
                    <select name="status" id="editStatus" class="form-select">
                        <option value="active">ACTIVE</option>
                        <option value="inactive">INACTIVE</option>
                    </select>
                </div>
            </div>
            <div class="modal-footer">
                <button type="button" class="btn btn-outline-secondary" data-bs-dismiss="modal">Batal</button>
                <button type="submit" class="btn btn-primary">Simpan Perubahan</button>
            </div>
        </form>
    </div>
</div>

<script>
document.addEventListener('DOMContentLoaded', () => {
    const modal = document.getElementById('editUserModal');
    if (!modal) return;
    modal.addEventListener('show.bs.modal', (event) => {
        const btn = event.relatedTarget;
        document.getElementById('editUid').value = btn.getAttribute('data-uid');
        document.getElementById('editUname').textContent = '@' + btn.getAttribute('data-username');
        document.getElementById('editFullname').value = btn.getAttribute('data-fullname');
        document.getElementById('editEmail').value = btn.getAttribute('data-email');
        document.getElementById('editRole').value = btn.getAttribute('data-role');
        document.getElementById('editStatus').value = btn.getAttribute('data-status');
    });
});
</script>

<?php require dirname(__DIR__) . '/partials/layout_end.php'; ?>
