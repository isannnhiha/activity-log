<?php
declare(strict_types=1);

require_once dirname(__DIR__) . '/middleware/auth.php';
require_once dirname(__DIR__) . '/core/Database.php';
require_once dirname(__DIR__) . '/core/IntegrityChecker.php';
require_once dirname(__DIR__) . '/core/ActivityLogger.php';
require_once dirname(__DIR__) . '/core/SecurityMonitor.php';

$pageTitle = 'My Activity Hash Detail';
$activeMenu = 'activities';

$pdo = Database::getConnection();
$logId = (int) ($_GET['id'] ?? 0);

$stmt = $pdo->prepare('SELECT al.*, u.username FROM activity_logs al LEFT JOIN users u ON u.id = al.user_id WHERE al.id = :id LIMIT 1');
$stmt->execute([':id' => $logId]);
$log = $stmt->fetch();

if (!$log) {
    setFlash('danger', 'Log aktivitas tidak ditemukan.');
    redirect('user/activities.php');
}

// Enforce ownership for non-admin users
if ($currentUser['role'] !== 'admin' && (int) $log['user_id'] !== (int) $currentUser['id']) {
    $secLog = logActivity(
        ActivityLogger::TYPE_UNAUTHORIZED_ACCESS,
        sprintf('User "%s" tried to view activity log #%d belonging to another user', $currentUser['username'], $logId),
        (int) $currentUser['id'],
        $pdo,
        false
    );
    (new SecurityMonitor($pdo))->createAlert(
        'UNAUTHORIZED_LOG_ACCESS',
        sprintf('User "%s" attempted to access log #%d without ownership', $currentUser['username'], $logId),
        SecurityMonitor::SEVERITY_MEDIUM,
        (int) $secLog['id']
    );
    setFlash('danger', 'Akses ditolak: Anda hanya dapat melihat detail hash aktivitas milik Anda sendiri.');
    redirect('user/activities.php');
}

$checker = new IntegrityChecker($pdo);
$verif = $checker->verifySingleLogContext($log);

require dirname(__DIR__) . '/partials/layout_start.php';
?>

<div class="mb-3">
    <a href="<?= e(url('user/activities.php')) ?>" class="btn btn-sm btn-outline-secondary">
        <i class="bi bi-arrow-left me-1"></i> Kembali ke Riwayat Aktivitas
    </a>
</div>

<div class="cyber-card p-4">
    <div class="d-flex flex-wrap justify-content-between align-items-center mb-4 gap-2">
        <div>
            <h5 class="fw-bold text-white mb-1">Log #<?= (int) $log['id'] ?> (Chain Seq #<?= (int) $log['chain_seq'] ?>)</h5>
            <span class="badge badge-status-info"><?= e($log['activity_type']) ?></span>
        </div>
        <span class="badge <?= $verif['status'] === 'VALID' ? 'badge-status-valid' : 'badge-status-tampered' ?> px-3 py-2">
            Status Verifikasi: <?= e($verif['status']) ?>
        </span>
    </div>

    <div class="row g-3 mb-4">
        <div class="col-md-6">
            <div class="small text-muted">Username</div>
            <div class="fw-semibold text-white"><?= e($log['username'] ?? '-') ?></div>
        </div>
        <div class="col-md-6">
            <div class="small text-muted">Timestamp</div>
            <div class="font-mono text-white"><?= e($log['created_at']) ?></div>
        </div>
        <div class="col-md-6">
            <div class="small text-muted">IP Address</div>
            <div class="font-mono text-white"><?= e($log['ip_address']) ?></div>
        </div>
        <div class="col-md-6">
            <div class="small text-muted">User Agent</div>
            <div class="small text-white text-break"><?= e($log['user_agent']) ?></div>
        </div>
        <div class="col-12">
            <div class="small text-muted">Description</div>
            <div class="p-2 rounded bg-dark border border-secondary border-opacity-25 text-white"><?= e($log['description']) ?></div>
        </div>
    </div>

    <hr class="border-secondary border-opacity-25">

    <div class="mb-3">
        <div class="d-flex justify-content-between align-items-center mb-1">
            <label class="small text-muted">Previous Hash</label>
            <button type="button" class="btn btn-sm btn-link text-info p-0" data-copy-text="<?= e($log['previous_hash']) ?>"><i class="bi bi-clipboard"></i> Copy</button>
        </div>
        <div class="hash-box"><?= e($log['previous_hash']) ?></div>
    </div>

    <div class="mb-3">
        <div class="d-flex justify-content-between align-items-center mb-1">
            <label class="small text-muted">Stored Current Hash (Database)</label>
            <button type="button" class="btn btn-sm btn-link text-info p-0" data-copy-text="<?= e($log['current_hash']) ?>"><i class="bi bi-clipboard"></i> Copy</button>
        </div>
        <div class="hash-box"><?= e($log['current_hash']) ?></div>
    </div>

    <div class="mb-3">
        <label class="small text-muted mb-1">Recomputed SHA-256 Hash</label>
        <div class="hash-box <?= $verif['hash_matches'] ? 'text-success border-success' : 'text-danger border-danger' ?>">
            <?= e($verif['computed_hash']) ?>
        </div>
    </div>

    <div>
        <label class="small text-muted mb-1">Canonical JSON Payload</label>
        <pre class="hash-box mb-0" style="white-space: pre-wrap;"><?= e($verif['canonical_json']) ?></pre>
    </div>
</div>

<?php require dirname(__DIR__) . '/partials/layout_end.php'; ?>
