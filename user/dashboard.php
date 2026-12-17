<?php
declare(strict_types=1);

require_once dirname(__DIR__) . '/middleware/auth.php';
require_once dirname(__DIR__) . '/core/Database.php';
require_once dirname(__DIR__) . '/core/IntegrityChecker.php';
require_once dirname(__DIR__) . '/core/ActivityLogger.php';

if ($currentUser['role'] === 'admin') {
    redirect('admin/dashboard.php');
}

$pageTitle = 'My Security Dashboard';
$activeMenu = 'dashboard';

$pdo = Database::getConnection();
$userId = (int) $currentUser['id'];

if (empty($_SESSION['_user_dash_logged']) || (time() - (int) $_SESSION['_user_dash_logged']) > 10) {
    logActivity(
        ActivityLogger::TYPE_ACCESS_DASHBOARD,
        sprintf('User "%s" accessed personal dashboard', $currentUser['username']),
        $userId,
        $pdo,
        false
    );
    $_SESSION['_user_dash_logged'] = time();
}

$stmtTotal = $pdo->prepare('SELECT COUNT(*) FROM activity_logs WHERE user_id = :uid');
$stmtTotal->execute([':uid' => $userId]);
$myTotalLogs = (int) $stmtTotal->fetchColumn();

$stmtRecent = $pdo->prepare(
    'SELECT * FROM activity_logs WHERE user_id = :uid ORDER BY chain_seq DESC, id DESC LIMIT 10'
);
$stmtRecent->execute([':uid' => $userId]);
$myRecentLogs = $stmtRecent->fetchAll();

$checker = new IntegrityChecker($pdo);
$validMine = 0;
$invalidMine = 0;
$statuses = [];
foreach ($myRecentLogs as $row) {
    $res = $checker->verifySingleLogContext($row);
    $statuses[(int) $row['id']] = $res['status'];
    if ($res['status'] === IntegrityChecker::STATUS_VALID) {
        $validMine++;
    } else {
        $invalidMine++;
    }
}

$stmtTypeDist = $pdo->prepare(
    'SELECT activity_type, COUNT(*) AS total
     FROM activity_logs
     WHERE user_id = :uid
     GROUP BY activity_type
     ORDER BY total DESC'
);
$stmtTypeDist->execute([':uid' => $userId]);
$typeRows = $stmtTypeDist->fetchAll();

require dirname(__DIR__) . '/partials/layout_start.php';
?>

<div class="row g-3 mb-4">
    <div class="col-md-4">
        <div class="cyber-card stat-card h-100">
            <div class="d-flex justify-content-between align-items-start">
                <div>
                    <div class="stat-label">Total Aktivitas Saya</div>
                    <div class="stat-value mt-1"><?= number_format($myTotalLogs) ?></div>
                </div>
                <div class="stat-icon bg-info bg-opacity-10 text-info"><i class="bi bi-activity"></i></div>
            </div>
        </div>
    </div>
    <div class="col-md-4">
        <div class="cyber-card stat-card stat-green h-100">
            <div class="d-flex justify-content-between align-items-start">
                <div>
                    <div class="stat-label">Log Terbaru Valid</div>
                    <div class="stat-value mt-1 text-success"><?= number_format($validMine) ?></div>
                </div>
                <div class="stat-icon bg-success bg-opacity-10 text-success"><i class="bi bi-shield-check"></i></div>
            </div>
        </div>
    </div>
    <div class="col-md-4">
        <div class="cyber-card stat-card h-100">
            <div class="d-flex justify-content-between align-items-start">
                <div>
                    <div class="stat-label">Login Terakhir</div>
                    <div class="fw-semibold text-white mt-2 small"><?= e(formatDateTime($currentUser['last_login_at'])) ?></div>
                    <div class="text-muted" style="font-size: 0.72rem;">Role: Standard User (Read-Only Logs)</div>
                </div>
                <div class="stat-icon bg-primary bg-opacity-10 text-primary"><i class="bi bi-person-badge"></i></div>
            </div>
        </div>
    </div>
</div>

<div class="row g-3">
    <div class="col-lg-8">
        <div class="cyber-card p-3 h-100">
            <div class="d-flex justify-content-between align-items-center mb-3">
                <h6 class="fw-semibold text-white mb-0"><i class="bi bi-clock-history text-info me-2"></i>Aktivitas Terbaru Saya</h6>
                <a href="<?= e(url('user/activities.php')) ?>" class="btn btn-sm btn-outline-info">Lihat Semua</a>
            </div>
            <div class="table-responsive">
                <table class="table table-cyber table-hover">
                    <thead>
                        <tr>
                            <th>Seq</th>
                            <th>Activity</th>
                            <th>IP Address</th>
                            <th>Timestamp</th>
                            <th>Status</th>
                            <th>Detail</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php if (empty($myRecentLogs)): ?>
                            <tr><td colspan="6" class="text-center text-muted py-4">Belum ada aktivitas.</td></tr>
                        <?php else: ?>
                            <?php foreach ($myRecentLogs as $log): ?>
                                <?php $st = $statuses[(int) $log['id']] ?? 'UNKNOWN'; ?>
                                <tr>
                                    <td class="font-mono">#<?= (int) $log['chain_seq'] ?></td>
                                    <td class="fw-medium text-info"><?= e($log['activity_type']) ?></td>
                                    <td class="font-mono small"><?= e($log['ip_address']) ?></td>
                                    <td class="small text-muted"><?= e(formatDateTime((string) $log['created_at'])) ?></td>
                                    <td>
                                        <span class="badge <?= $st === 'VALID' ? 'badge-status-valid' : 'badge-status-tampered' ?>">
                                            <?= e($st) ?>
                                        </span>
                                    </td>
                                    <td>
                                        <a href="<?= e(url('user/activity-detail.php?id=' . (int) $log['id'])) ?>" class="btn btn-sm btn-outline-secondary">
                                            <i class="bi bi-eye"></i>
                                        </a>
                                    </td>
                                </tr>
                            <?php endforeach; ?>
                        <?php endif; ?>
                    </tbody>
                </table>
            </div>
        </div>
    </div>

    <div class="col-lg-4">
        <div class="cyber-card p-3 h-100">
            <h6 class="fw-semibold text-white mb-3"><i class="bi bi-pie-chart text-info me-2"></i>Ringkasan Aktivitas</h6>
            <div style="height: 250px;">
                <canvas id="userTypeChart"></canvas>
            </div>
        </div>
    </div>
</div>

<script>
document.addEventListener('DOMContentLoaded', () => {
    new Chart(document.getElementById('userTypeChart'), {
        type: 'doughnut',
        data: {
            labels: <?= json_encode(array_column($typeRows, 'activity_type') ?: ['No Data'], JSON_THROW_ON_ERROR) ?>,
            datasets: [{
                data: <?= json_encode(array_map('intval', array_column($typeRows, 'total')) ?: [0], JSON_THROW_ON_ERROR) ?>,
                backgroundColor: ['#3b82f6', '#0ea5e9', '#10b981', '#f59e0b', '#8b5cf6', '#ef4444'],
                borderWidth: 0
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { position: 'bottom', labels: { color: '#94a3b8', boxWidth: 12 } } }
        }
    });
});
</script>

<?php require dirname(__DIR__) . '/partials/layout_end.php'; ?>
