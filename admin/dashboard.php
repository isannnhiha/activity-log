<?php
declare(strict_types=1);

require_once dirname(__DIR__) . '/middleware/admin.php';
require_once dirname(__DIR__) . '/core/Database.php';
require_once dirname(__DIR__) . '/core/IntegrityChecker.php';
require_once dirname(__DIR__) . '/core/SecurityMonitor.php';
require_once dirname(__DIR__) . '/core/ActivityLogger.php';

$pageTitle = 'Admin Security Dashboard';
$activeMenu = 'dashboard';

$pdo = Database::getConnection();

if (empty($_SESSION['_admin_dash_logged']) || (time() - (int) $_SESSION['_admin_dash_logged']) > 10) {
    logActivity(
        ActivityLogger::TYPE_ACCESS_DASHBOARD,
        sprintf('Administrator "%s" accessed Admin Security Dashboard', $currentUser['username']),
        (int) $currentUser['id'],
        $pdo,
        false
    );
    $_SESSION['_admin_dash_logged'] = time();
}

// Live read-only chain verification for accurate dashboard metrics
$checker = new IntegrityChecker($pdo);
$liveVerification = $checker->runVerification(null, false, false);
$lastSavedReport = $checker->getLatestReport();

$monitor = new SecurityMonitor($pdo);
$openAlertsCount = $monitor->countOpenAlerts();
$totalAlertsCount = $monitor->countAlerts();
$recentAlerts = $monitor->getRecentAlerts(5);

// Actual database statistics
$totalUsers = (int) $pdo->query("SELECT COUNT(*) FROM users WHERE status != 'deleted'")->fetchColumn();
$totalActivities = (int) $pdo->query('SELECT COUNT(*) FROM activity_logs')->fetchColumn();
$validLogs = (int) $liveVerification['valid_logs'];
$invalidLogs = (int) $liveVerification['invalid_logs'] + (int) $liveVerification['broken_chains'];

// Recent activities (latest 8)
$recentActivities = $pdo->query(
    'SELECT al.*, u.username
     FROM activity_logs al
     LEFT JOIN users u ON u.id = al.user_id
     ORDER BY al.chain_seq DESC, al.id DESC
     LIMIT 8'
)->fetchAll();

// Chart 1: Daily activity counts (last 14 days)
$dailyRows = $pdo->query(
    'SELECT DATE(created_at) AS log_date, COUNT(*) AS total
     FROM activity_logs
     WHERE created_at >= DATE_SUB(CURDATE(), INTERVAL 13 DAY)
     GROUP BY DATE(created_at)
     ORDER BY log_date ASC'
)->fetchAll();
$dailyMap = [];
foreach ($dailyRows as $r) {
    $dailyMap[$r['log_date']] = (int) $r['total'];
}
$dailyLabels = [];
$dailyCounts = [];
for ($i = 13; $i >= 0; $i--) {
    $d = date('Y-m-d', strtotime("-{$i} days"));
    $dailyLabels[] = date('d M', strtotime($d));
    $dailyCounts[] = $dailyMap[$d] ?? 0;
}

// Chart 2: Activity distribution by type
$typeRows = $pdo->query(
    'SELECT activity_type, COUNT(*) AS total
     FROM activity_logs
     GROUP BY activity_type
     ORDER BY total DESC
     LIMIT 8'
)->fetchAll();
$typeLabels = array_map(static fn(array $r): string => (string) $r['activity_type'], $typeRows);
$typeCounts = array_map(static fn(array $r): int => (int) $r['total'], $typeRows);

// Chart 3: Activity by user
$userRows = $pdo->query(
    "SELECT COALESCE(u.username, 'Guest/Unknown') AS uname, COUNT(*) AS total
     FROM activity_logs al
     LEFT JOIN users u ON u.id = al.user_id
     GROUP BY al.user_id, u.username
     ORDER BY total DESC
     LIMIT 8"
)->fetchAll();
$userLabels = array_map(static fn(array $r): string => (string) $r['uname'], $userRows);
$userCounts = array_map(static fn(array $r): int => (int) $r['total'], $userRows);

// Chart 4: Verification status history
$verifRows = $pdo->query(
    'SELECT overall_status, COUNT(*) AS total
     FROM verification_reports
     GROUP BY overall_status'
)->fetchAll();
$verifLabels = array_map(static fn(array $r): string => (string) $r['overall_status'], $verifRows);
$verifCounts = array_map(static fn(array $r): int => (int) $r['total'], $verifRows);

$overallStatus = (string) $liveVerification['overall_status'];
$isSafe = ($overallStatus === IntegrityChecker::STATUS_VALID);

require dirname(__DIR__) . '/partials/layout_start.php';
?>

<!-- Integrity Banner -->
<div class="cyber-card p-3 mb-4 border <?= $isSafe ? 'border-success border-opacity-50' : 'border-danger border-opacity-75' ?>">
    <div class="d-flex flex-wrap align-items-center justify-content-between gap-3">
        <div class="d-flex align-items-center gap-3">
            <div class="stat-icon <?= $isSafe ? 'bg-success bg-opacity-10 text-success' : 'bg-danger bg-opacity-10 text-danger' ?>">
                <i class="bi <?= $isSafe ? 'bi-shield-check' : 'bi-shield-exclamation' ?> fs-4"></i>
            </div>
            <div>
                <div class="d-flex align-items-center gap-2">
                    <span class="fw-bold text-white">Live Hash Chain Integrity Status:</span>
                    <span class="badge <?= $isSafe ? 'badge-status-valid' : 'badge-status-tampered' ?> px-2 py-1">
                        <?= e($overallStatus) ?>
                    </span>
                </div>
                <div class="text-muted small mt-1"><?= e($liveVerification['summary']) ?></div>
            </div>
        </div>
        <div class="d-flex gap-2">
            <a href="<?= e(url('admin/hash-explorer.php')) ?>" class="btn btn-sm btn-outline-info">
                <i class="bi bi-diagram-3 me-1"></i> Hash Explorer
            </a>
            <form method="post" action="<?= e(url('admin/integrity-check.php')) ?>">
                <?= csrfField() ?>
                <input type="hidden" name="action" value="run_check">
                <button type="submit" class="btn btn-sm <?= $isSafe ? 'btn-success' : 'btn-danger' ?>">
                    <i class="bi bi-shield-check me-1"></i> Run Integrity Check
                </button>
            </form>
        </div>
    </div>
</div>

<!-- Stat Cards -->
<div class="row g-3 mb-4">
    <div class="col-6 col-xl-2">
        <div class="cyber-card stat-card h-100">
            <div class="d-flex justify-content-between align-items-start">
                <div>
                    <div class="stat-label">Total Users</div>
                    <div class="stat-value mt-1"><?= number_format($totalUsers) ?></div>
                </div>
                <div class="stat-icon bg-primary bg-opacity-10 text-primary"><i class="bi bi-people"></i></div>
            </div>
        </div>
    </div>
    <div class="col-6 col-xl-2">
        <div class="cyber-card stat-card h-100">
            <div class="d-flex justify-content-between align-items-start">
                <div>
                    <div class="stat-label">Total Activities</div>
                    <div class="stat-value mt-1"><?= number_format($totalActivities) ?></div>
                </div>
                <div class="stat-icon bg-info bg-opacity-10 text-info"><i class="bi bi-activity"></i></div>
            </div>
        </div>
    </div>
    <div class="col-6 col-xl-2">
        <div class="cyber-card stat-card stat-green h-100">
            <div class="d-flex justify-content-between align-items-start">
                <div>
                    <div class="stat-label">Valid Logs</div>
                    <div class="stat-value mt-1 text-success"><?= number_format($validLogs) ?></div>
                </div>
                <div class="stat-icon bg-success bg-opacity-10 text-success"><i class="bi bi-check2-circle"></i></div>
            </div>
        </div>
    </div>
    <div class="col-6 col-xl-2">
        <div class="cyber-card stat-card stat-red h-100">
            <div class="d-flex justify-content-between align-items-start">
                <div>
                    <div class="stat-label">Invalid Logs</div>
                    <div class="stat-value mt-1 <?= $invalidLogs > 0 ? 'text-danger' : 'text-white' ?>"><?= number_format($invalidLogs) ?></div>
                </div>
                <div class="stat-icon bg-danger bg-opacity-10 text-danger"><i class="bi bi-x-octagon"></i></div>
            </div>
        </div>
    </div>
    <div class="col-6 col-xl-2">
        <div class="cyber-card stat-card stat-amber h-100">
            <div class="d-flex justify-content-between align-items-start">
                <div>
                    <div class="stat-label">Security Alerts</div>
                    <div class="stat-value mt-1 <?= $openAlertsCount > 0 ? 'text-warning' : 'text-white' ?>"><?= number_format($openAlertsCount) ?></div>
                    <div class="text-muted" style="font-size: 0.7rem;">Total: <?= number_format($totalAlertsCount) ?></div>
                </div>
                <div class="stat-icon bg-warning bg-opacity-10 text-warning"><i class="bi bi-exclamation-triangle"></i></div>
            </div>
        </div>
    </div>
    <div class="col-6 col-xl-2">
        <div class="cyber-card stat-card h-100">
            <div class="d-flex justify-content-between align-items-start">
                <div>
                    <div class="stat-label">Last Audit Check</div>
                    <?php if ($lastSavedReport): ?>
                        <div class="fw-bold text-white mt-1 small"><?= e(formatDateTime((string) $lastSavedReport['checked_at'])) ?></div>
                        <span class="badge <?= $lastSavedReport['overall_status'] === 'VALID' ? 'badge-status-valid' : 'badge-status-tampered' ?> mt-1">
                            <?= e($lastSavedReport['overall_status']) ?>
                        </span>
                    <?php else: ?>
                        <div class="text-warning small fw-semibold mt-2">Belum ada audit</div>
                    <?php endif; ?>
                </div>
                <div class="stat-icon bg-primary bg-opacity-10 text-info"><i class="bi bi-clock-history"></i></div>
            </div>
        </div>
    </div>
</div>

<!-- Charts Row -->
<div class="row g-3 mb-4">
    <div class="col-lg-8">
        <div class="cyber-card p-3 h-100">
            <div class="d-flex justify-content-between align-items-center mb-3">
                <h6 class="fw-semibold text-white mb-0"><i class="bi bi-graph-up text-info me-2"></i>Aktivitas Harian (14 Hari Terakhir)</h6>
                <span class="text-muted small">Real-time database log</span>
            </div>
            <div style="height: 250px;">
                <canvas id="dailyActivityChart"></canvas>
            </div>
        </div>
    </div>
    <div class="col-lg-4">
        <div class="cyber-card p-3 h-100">
            <h6 class="fw-semibold text-white mb-3"><i class="bi bi-pie-chart text-info me-2"></i>Distribusi Jenis Aktivitas</h6>
            <div style="height: 250px;">
                <canvas id="typeDistChart"></canvas>
            </div>
        </div>
    </div>
</div>

<div class="row g-3 mb-4">
    <div class="col-lg-6">
        <div class="cyber-card p-3 h-100">
            <h6 class="fw-semibold text-white mb-3"><i class="bi bi-person-lines-fill text-info me-2"></i>Aktivitas Berdasarkan Pengguna</h6>
            <div style="height: 230px;">
                <canvas id="userActivityChart"></canvas>
            </div>
        </div>
    </div>
    <div class="col-lg-6">
        <div class="cyber-card p-3 h-100">
            <h6 class="fw-semibold text-white mb-3"><i class="bi bi-shield-shaded text-info me-2"></i>Riwayat Status Verifikasi</h6>
            <div style="height: 230px;">
                <canvas id="verificationStatusChart"></canvas>
            </div>
        </div>
    </div>
</div>

<!-- Recent Activity & Security Alerts -->
<div class="row g-3">
    <div class="col-lg-7">
        <div class="cyber-card p-3 h-100">
            <div class="d-flex justify-content-between align-items-center mb-3">
                <h6 class="fw-semibold text-white mb-0"><i class="bi bi-journal-code text-info me-2"></i>Recent Activity</h6>
                <a href="<?= e(url('admin/activities.php')) ?>" class="btn btn-sm btn-outline-secondary">Lihat Semua</a>
            </div>
            <div class="table-responsive">
                <table class="table table-cyber table-hover">
                    <thead>
                        <tr>
                            <th>Seq</th>
                            <th>User</th>
                            <th>Activity</th>
                            <th>Time</th>
                            <th>Hash Status</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php if (empty($recentActivities)): ?>
                            <tr><td colspan="5" class="text-center text-muted py-4">Belum ada aktivitas tercatat.</td></tr>
                        <?php else: ?>
                            <?php foreach ($recentActivities as $act): ?>
                                <?php
                                    $st = $liveVerification['log_statuses'][(int) $act['id']]['status'] ?? 'UNKNOWN';
                                    $badgeCls = $st === 'VALID' ? 'badge-status-valid' : 'badge-status-tampered';
                                ?>
                                <tr>
                                    <td class="font-mono">#<?= (int) $act['chain_seq'] ?></td>
                                    <td><?= e($act['username'] ?? 'Guest') ?></td>
                                    <td>
                                        <a href="<?= e(url('admin/activity-detail.php?id=' . (int) $act['id'])) ?>" class="text-info text-decoration-none fw-medium">
                                            <?= e($act['activity_type']) ?>
                                        </a>
                                    </td>
                                    <td class="small text-muted"><?= e(formatDateTime((string) $act['created_at'])) ?></td>
                                    <td><span class="badge <?= $badgeCls ?>"><?= e($st) ?></span></td>
                                </tr>
                            <?php endforeach; ?>
                        <?php endif; ?>
                    </tbody>
                </table>
            </div>
        </div>
    </div>

    <div class="col-lg-5">
        <div class="cyber-card p-3 h-100">
            <div class="d-flex justify-content-between align-items-center mb-3">
                <h6 class="fw-semibold text-white mb-0"><i class="bi bi-bell text-warning me-2"></i>Recent Security Alerts</h6>
                <a href="<?= e(url('admin/alerts.php')) ?>" class="btn btn-sm btn-outline-secondary">Kelola Alerts</a>
            </div>
            <?php if (empty($recentAlerts)): ?>
                <div class="text-center text-muted py-4">
                    <i class="bi bi-shield-check fs-2 text-success d-block mb-2"></i>
                    Tidak ada security alert tercatat.
                </div>
            <?php else: ?>
                <div class="d-flex flex-column gap-2">
                    <?php foreach ($recentAlerts as $alert): ?>
                        <?php
                            $sevClass = match ($alert['severity']) {
                                'CRITICAL', 'HIGH' => 'badge-status-tampered',
                                'MEDIUM' => 'badge-status-warning',
                                default => 'badge-status-info',
                            };
                        ?>
                        <div class="p-2 rounded border border-secondary border-opacity-25 bg-dark bg-opacity-50">
                            <div class="d-flex justify-content-between align-items-center mb-1">
                                <span class="badge <?= $sevClass ?>"><?= e($alert['severity']) ?></span>
                                <span class="badge <?= $alert['status'] === 'OPEN' ? 'bg-danger' : 'bg-success' ?> bg-opacity-75">
                                    <?= e($alert['status']) ?>
                                </span>
                            </div>
                            <div class="fw-semibold small text-white"><?= e($alert['alert_type']) ?></div>
                            <div class="text-muted small text-truncate"><?= e($alert['description']) ?></div>
                            <div class="text-muted mt-1" style="font-size: 0.72rem;"><?= e(formatDateTime((string) $alert['created_at'])) ?></div>
                        </div>
                    <?php endforeach; ?>
                </div>
            <?php endif; ?>
        </div>
    </div>
</div>

<script>
document.addEventListener('DOMContentLoaded', () => {
    const gridColor = 'rgba(148, 163, 184, 0.12)';
    const textColor = '#94a3b8';
    const palette = ['#3b82f6', '#0ea5e9', '#10b981', '#f59e0b', '#8b5cf6', '#ec4899', '#ef4444', '#14b8a6'];

    new Chart(document.getElementById('dailyActivityChart'), {
        type: 'line',
        data: {
            labels: <?= json_encode($dailyLabels, JSON_THROW_ON_ERROR) ?>,
            datasets: [{
                label: 'Aktivitas Harian',
                data: <?= json_encode($dailyCounts, JSON_THROW_ON_ERROR) ?>,
                borderColor: '#0ea5e9',
                backgroundColor: 'rgba(14, 165, 233, 0.16)',
                fill: true,
                tension: 0.35,
                pointRadius: 3
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { labels: { color: textColor } } },
            scales: {
                x: { ticks: { color: textColor }, grid: { color: gridColor } },
                y: { beginAtZero: true, ticks: { precision: 0, color: textColor }, grid: { color: gridColor } }
            }
        }
    });

    new Chart(document.getElementById('typeDistChart'), {
        type: 'doughnut',
        data: {
            labels: <?= json_encode($typeLabels ?: ['No Data'], JSON_THROW_ON_ERROR) ?>,
            datasets: [{
                data: <?= json_encode($typeCounts ?: [0], JSON_THROW_ON_ERROR) ?>,
                backgroundColor: palette,
                borderWidth: 0
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { position: 'bottom', labels: { color: textColor, boxWidth: 12, font: { size: 11 } } } }
        }
    });

    new Chart(document.getElementById('userActivityChart'), {
        type: 'bar',
        data: {
            labels: <?= json_encode($userLabels ?: ['No Data'], JSON_THROW_ON_ERROR) ?>,
            datasets: [{
                label: 'Jumlah Aktivitas',
                data: <?= json_encode($userCounts ?: [0], JSON_THROW_ON_ERROR) ?>,
                backgroundColor: 'rgba(59, 130, 246, 0.7)',
                borderColor: '#3b82f6',
                borderWidth: 1,
                borderRadius: 6
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { display: false } },
            scales: {
                x: { ticks: { color: textColor }, grid: { color: gridColor } },
                y: { beginAtZero: true, ticks: { precision: 0, color: textColor }, grid: { color: gridColor } }
            }
        }
    });

    new Chart(document.getElementById('verificationStatusChart'), {
        type: 'bar',
        data: {
            labels: <?= json_encode($verifLabels ?: ['Belum Ada Audit'], JSON_THROW_ON_ERROR) ?>,
            datasets: [{
                label: 'Jumlah Pemeriksaan',
                data: <?= json_encode($verifCounts ?: [0], JSON_THROW_ON_ERROR) ?>,
                backgroundColor: (ctx) => {
                    const label = ctx.chart.data.labels[ctx.dataIndex];
                    if (label === 'VALID') return 'rgba(16, 185, 129, 0.75)';
                    if (label === 'Belum Ada Audit') return 'rgba(148, 163, 184, 0.4)';
                    return 'rgba(239, 68, 68, 0.75)';
                },
                borderRadius: 6
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { display: false } },
            scales: {
                x: { ticks: { color: textColor }, grid: { color: gridColor } },
                y: { beginAtZero: true, ticks: { precision: 0, color: textColor }, grid: { color: gridColor } }
            }
        }
    });
});
</script>

<?php require dirname(__DIR__) . '/partials/layout_end.php'; ?>
