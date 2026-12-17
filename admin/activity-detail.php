<?php
declare(strict_types=1);

require_once dirname(__DIR__) . '/middleware/admin.php';
require_once dirname(__DIR__) . '/core/Database.php';
require_once dirname(__DIR__) . '/core/IntegrityChecker.php';
require_once dirname(__DIR__) . '/core/ActivityLogger.php';

$pageTitle = 'Activity Log Cryptographic Detail';
$activeMenu = 'activities';

$pdo = Database::getConnection();
$logId = (int) ($_GET['id'] ?? 0);

$stmt = $pdo->prepare(
    'SELECT al.*, u.username, u.full_name, u.role
     FROM activity_logs al
     LEFT JOIN users u ON u.id = al.user_id
     WHERE al.id = :id
     LIMIT 1'
);
$stmt->execute([':id' => $logId]);
$log = $stmt->fetch();

if (!$log) {
    setFlash('danger', 'Log aktivitas tidak ditemukan.');
    redirect('admin/activities.php');
}

if (empty($_SESSION['_viewed_log_' . $logId])) {
    logActivity(
        ActivityLogger::TYPE_VIEW_ACTIVITY,
        sprintf('Administrator "%s" inspected cryptographic detail of log #%d', $currentUser['username'], $logId),
        (int) $currentUser['id'],
        $pdo,
        false
    );
    $_SESSION['_viewed_log_' . $logId] = true;
}

$checker = new IntegrityChecker($pdo);
$verif = $checker->verifySingleLogContext($log);

// Adjacent logs for chain navigation
$prevLogStmt = $pdo->prepare('SELECT id, chain_seq FROM activity_logs WHERE chain_seq < :seq ORDER BY chain_seq DESC LIMIT 1');
$prevLogStmt->execute([':seq' => (int) $log['chain_seq']]);
$prevLog = $prevLogStmt->fetch();

$nextLogStmt = $pdo->prepare('SELECT id, chain_seq FROM activity_logs WHERE chain_seq > :seq ORDER BY chain_seq ASC LIMIT 1');
$nextLogStmt->execute([':seq' => (int) $log['chain_seq']]);
$nextLog = $nextLogStmt->fetch();

$isValid = ($verif['status'] === IntegrityChecker::STATUS_VALID);

require dirname(__DIR__) . '/partials/layout_start.php';
?>

<div class="d-flex flex-wrap justify-content-between align-items-center mb-3 gap-2">
    <a href="<?= e(url('admin/activities.php')) ?>" class="btn btn-sm btn-outline-secondary">
        <i class="bi bi-arrow-left me-1"></i> Kembali ke Activity History
    </a>
    <div class="d-flex gap-2">
        <?php if ($prevLog): ?>
            <a href="<?= e(url('admin/activity-detail.php?id=' . (int) $prevLog['id'])) ?>" class="btn btn-sm btn-outline-info">
                <i class="bi bi-chevron-left"></i> Prev (#<?= (int) $prevLog['id'] ?>)
            </a>
        <?php endif; ?>
        <?php if ($nextLog): ?>
            <a href="<?= e(url('admin/activity-detail.php?id=' . (int) $nextLog['id'])) ?>" class="btn btn-sm btn-outline-info">
                Next (#<?= (int) $nextLog['id'] ?>) <i class="bi bi-chevron-right"></i>
            </a>
        <?php endif; ?>
    </div>
</div>

<div class="cyber-card p-4 mb-4 border <?= $isValid ? 'border-success border-opacity-50' : 'border-danger border-opacity-75' ?>">
    <div class="d-flex flex-wrap justify-content-between align-items-center mb-4 gap-2">
        <div>
            <h4 class="fw-bold text-white mb-1">Log #<?= (int) $log['id'] ?> <span class="text-muted fs-6 font-mono">(Chain Seq #<?= (int) $log['chain_seq'] ?>)</span></h4>
            <span class="badge badge-status-info"><?= e($log['activity_type']) ?></span>
        </div>
        <span class="badge <?= $isValid ? 'badge-status-valid' : 'badge-status-tampered' ?> fs-6 px-3 py-2">
            <i class="bi <?= $isValid ? 'bi-shield-check' : 'bi-shield-x' ?> me-1"></i>
            <?= e($verif['status']) ?>
        </span>
    </div>

    <div class="row g-3 mb-4">
        <div class="col-md-3">
            <div class="small text-muted">User ID</div>
            <div class="font-mono text-white"><?= $log['user_id'] !== null ? '#' . (int) $log['user_id'] : 'NULL' ?></div>
        </div>
        <div class="col-md-3">
            <div class="small text-muted">Username</div>
            <div class="fw-semibold text-white"><?= e($log['username'] ?? 'Guest / Unknown') ?></div>
        </div>
        <div class="col-md-3">
            <div class="small text-muted">IP Address</div>
            <div class="font-mono text-white"><?= e($log['ip_address']) ?></div>
        </div>
        <div class="col-md-3">
            <div class="small text-muted">Timestamp</div>
            <div class="font-mono text-white"><?= e($log['created_at']) ?></div>
        </div>
        <div class="col-12">
            <div class="small text-muted">Description</div>
            <div class="p-3 rounded bg-dark border border-secondary border-opacity-25 text-white"><?= e($log['description']) ?></div>
        </div>
        <div class="col-12">
            <div class="small text-muted">User Agent</div>
            <div class="small text-muted text-break font-mono"><?= e($log['user_agent']) ?></div>
        </div>
    </div>

    <h6 class="fw-semibold text-info mb-3"><i class="bi bi-fingerprint me-2"></i>Verifikasi Kriptografi SHA-256</h6>

    <div class="mb-3">
        <div class="d-flex justify-content-between align-items-center mb-1">
            <span class="small text-muted">Previous Hash (Tersimpan di Database)</span>
            <button type="button" class="btn btn-sm btn-link text-info p-0" data-copy-text="<?= e($log['previous_hash']) ?>"><i class="bi bi-clipboard"></i> Copy</button>
        </div>
        <div class="hash-box <?= $verif['prev_matches'] ? 'border-success' : 'border-danger text-danger' ?>">
            <?= e($log['previous_hash']) ?>
        </div>
        <?php if (!$verif['prev_matches']): ?>
            <div class="small text-danger mt-1">
                Expected Previous Hash: <code class="text-warning"><?= e($verif['expected_previous_hash'] ?: '(Predecessor missing)') ?></code>
            </div>
        <?php endif; ?>
    </div>

    <div class="mb-3">
        <div class="d-flex justify-content-between align-items-center mb-1">
            <span class="small text-muted">Current Hash (Tersimpan di Database)</span>
            <button type="button" class="btn btn-sm btn-link text-info p-0" data-copy-text="<?= e($log['current_hash']) ?>"><i class="bi bi-clipboard"></i> Copy</button>
        </div>
        <div class="hash-box"><?= e($log['current_hash']) ?></div>
    </div>

    <div class="mb-3">
        <div class="d-flex justify-content-between align-items-center mb-1">
            <span class="small text-muted">Computed Hash (Hasil Perhitungan Ulang SHA-256)</span>
            <span class="badge <?= $verif['hash_matches'] ? 'badge-status-valid' : 'badge-status-tampered' ?>">
                <?= $verif['hash_matches'] ? 'hash_equals() MATCH' : 'hash_equals() MISMATCH' ?>
            </span>
        </div>
        <div class="hash-box <?= $verif['hash_matches'] ? 'text-success border-success' : 'text-danger border-danger' ?>">
            <?= e($verif['computed_hash']) ?>
        </div>
    </div>

    <div>
        <span class="small text-muted d-block mb-1">Canonical JSON Data (Input Sebelum Digabung dengan Previous Hash)</span>
        <pre class="hash-box mb-0" style="white-space: pre-wrap;"><?= e($verif['canonical_json']) ?></pre>
    </div>
</div>

<?php require dirname(__DIR__) . '/partials/layout_end.php'; ?>
