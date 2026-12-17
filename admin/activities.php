<?php
declare(strict_types=1);

require_once dirname(__DIR__) . '/middleware/admin.php';
require_once dirname(__DIR__) . '/core/Database.php';
require_once dirname(__DIR__) . '/core/IntegrityChecker.php';
require_once dirname(__DIR__) . '/core/ActivityLogger.php';

$pageTitle = 'Activity History';
$activeMenu = 'activities';

$pdo = Database::getConnection();

$search = trim((string) ($_GET['search'] ?? ''));
$userFilter = (int) ($_GET['user_id'] ?? 0);
$typeFilter = trim((string) ($_GET['type'] ?? ''));
$dateFrom = trim((string) ($_GET['date_from'] ?? ''));
$dateTo = trim((string) ($_GET['date_to'] ?? ''));
$page = max(1, (int) ($_GET['page'] ?? 1));
$perPage = 15;
$offset = ($page - 1) * $perPage;

$where = [];
$params = [];

if ($search !== '') {
    $where[] = '(al.activity_type LIKE :search OR al.description LIKE :search OR al.ip_address LIKE :search OR u.username LIKE :search)';
    $params[':search'] = '%' . $search . '%';
}
if ($userFilter > 0) {
    $where[] = 'al.user_id = :user_id';
    $params[':user_id'] = $userFilter;
}
if ($typeFilter !== '') {
    $where[] = 'al.activity_type = :type';
    $params[':type'] = $typeFilter;
}
if ($dateFrom !== '') {
    $where[] = 'DATE(al.created_at) >= :date_from';
    $params[':date_from'] = $dateFrom;
}
if ($dateTo !== '') {
    $where[] = 'DATE(al.created_at) <= :date_to';
    $params[':date_to'] = $dateTo;
}

$whereSql = $where ? ('WHERE ' . implode(' AND ', $where)) : '';

$countStmt = $pdo->prepare(
    "SELECT COUNT(*) FROM activity_logs al LEFT JOIN users u ON u.id = al.user_id $whereSql"
);
$countStmt->execute($params);
$totalRows = (int) $countStmt->fetchColumn();
$totalPages = max(1, (int) ceil($totalRows / $perPage));

$sql = "SELECT al.*, u.username
        FROM activity_logs al
        LEFT JOIN users u ON u.id = al.user_id
        $whereSql
        ORDER BY al.chain_seq DESC, al.id DESC
        LIMIT :limit OFFSET :offset";
$stmt = $pdo->prepare($sql);
foreach ($params as $k => $v) {
    $stmt->bindValue($k, $v, is_int($v) ? PDO::PARAM_INT : PDO::PARAM_STR);
}
$stmt->bindValue(':limit', $perPage, PDO::PARAM_INT);
$stmt->bindValue(':offset', $offset, PDO::PARAM_INT);
$stmt->execute();
$logs = $stmt->fetchAll();

// Full chain verification map for accurate row badges
$checker = new IntegrityChecker($pdo);
$verification = $checker->runVerification(null, false, false);

$usersList = $pdo->query('SELECT id, username, full_name FROM users ORDER BY username ASC')->fetchAll();

require dirname(__DIR__) . '/partials/layout_start.php';
?>

<div class="cyber-card p-3 mb-4">
    <form method="get" class="row g-2 align-items-end">
        <div class="col-md-3">
            <label class="form-label small text-muted">Pencarian Aktivitas</label>
            <input type="text" name="search" class="form-control form-control-sm" value="<?= e($search) ?>" placeholder="Kata kunci deskripsi, IP, user...">
        </div>
        <div class="col-md-2">
            <label class="form-label small text-muted">Pengguna</label>
            <select name="user_id" class="form-select form-select-sm">
                <option value="0">Semua User</option>
                <?php foreach ($usersList as $u): ?>
                    <option value="<?= (int) $u['id'] ?>" <?= $userFilter === (int) $u['id'] ? 'selected' : '' ?>>
                        <?= e($u['username']) ?>
                    </option>
                <?php endforeach; ?>
            </select>
        </div>
        <div class="col-md-2">
            <label class="form-label small text-muted">Jenis Aktivitas</label>
            <select name="type" class="form-select form-select-sm">
                <option value="">Semua Jenis</option>
                <?php foreach (ActivityLogger::getActivityTypes() as $t): ?>
                    <option value="<?= e($t) ?>" <?= $typeFilter === $t ? 'selected' : '' ?>><?= e($t) ?></option>
                <?php endforeach; ?>
            </select>
        </div>
        <div class="col-md-2">
            <label class="form-label small text-muted">Dari Tanggal</label>
            <input type="date" name="date_from" class="form-control form-control-sm" value="<?= e($dateFrom) ?>">
        </div>
        <div class="col-md-2">
            <label class="form-label small text-muted">Sampai Tanggal</label>
            <input type="date" name="date_to" class="form-control form-control-sm" value="<?= e($dateTo) ?>">
        </div>
        <div class="col-md-1 d-grid">
            <button type="submit" class="btn btn-sm btn-primary"><i class="bi bi-search"></i></button>
        </div>
    </form>
</div>

<div class="cyber-card p-3">
    <div class="d-flex flex-wrap justify-content-between align-items-center mb-3 gap-2">
        <div class="small text-muted">
            Menampilkan <strong><?= count($logs) ?></strong> dari <strong><?= number_format($totalRows) ?></strong> entri log
        </div>
        <div class="d-flex gap-2 align-items-center">
            <span class="badge badge-status-info"><i class="bi bi-lock me-1"></i> Append-Only Immutable Logs</span>
            <?php if ($search !== '' || $userFilter > 0 || $typeFilter !== '' || $dateFrom !== '' || $dateTo !== ''): ?>
                <a href="<?= e(url('admin/activities.php')) ?>" class="btn btn-sm btn-outline-secondary">Reset Filter</a>
            <?php endif; ?>
        </div>
    </div>

    <div class="table-responsive">
        <table class="table table-cyber table-hover">
            <thead>
                <tr>
                    <th>ID / Seq</th>
                    <th>Username</th>
                    <th>Activity</th>
                    <th>Description</th>
                    <th>IP Address</th>
                    <th>Timestamp</th>
                    <th>Hash Status</th>
                    <th>Aksi</th>
                </tr>
            </thead>
            <tbody>
                <?php if (empty($logs)): ?>
                    <tr><td colspan="8" class="text-center text-muted py-4">Tidak ada log aktivitas ditemukan.</td></tr>
                <?php else: ?>
                    <?php foreach ($logs as $log): ?>
                        <?php
                            $logId = (int) $log['id'];
                            $statusInfo = $verification['log_statuses'][$logId] ?? ['status' => 'UNKNOWN'];
                            $status = (string) $statusInfo['status'];
                            $badgeClass = $status === 'VALID' ? 'badge-status-valid' : 'badge-status-tampered';
                        ?>
                        <tr>
                            <td class="font-mono">#<?= $logId ?> <small class="text-muted">(S<?= (int) $log['chain_seq'] ?>)</small></td>
                            <td><?= e($log['username'] ?? 'Guest/System') ?></td>
                            <td><span class="badge badge-status-info"><?= e($log['activity_type']) ?></span></td>
                            <td class="small" style="max-width: 300px;"><?= e($log['description']) ?></td>
                            <td class="font-mono small"><?= e($log['ip_address']) ?></td>
                            <td class="small text-muted"><?= e(formatDateTime((string) $log['created_at'])) ?></td>
                            <td><span class="badge <?= $badgeClass ?>"><?= e($status) ?></span></td>
                            <td>
                                <a href="<?= e(url('admin/activity-detail.php?id=' . $logId)) ?>" class="btn btn-sm btn-outline-info">
                                    <i class="bi bi-eye"></i> Detail
                                </a>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                <?php endif; ?>
            </tbody>
        </table>
    </div>

    <?php if ($totalPages > 1): ?>
        <nav class="mt-3">
            <ul class="pagination pagination-sm justify-content-end mb-0 flex-wrap">
                <?php for ($p = 1; $p <= $totalPages; $p++): ?>
                    <?php
                        $qs = http_build_query([
                            'search' => $search,
                            'user_id' => $userFilter,
                            'type' => $typeFilter,
                            'date_from' => $dateFrom,
                            'date_to' => $dateTo,
                            'page' => $p,
                        ]);
                    ?>
                    <li class="page-item <?= $p === $page ? 'active' : '' ?>">
                        <a class="page-link" href="?<?= e($qs) ?>"><?= $p ?></a>
                    </li>
                <?php endfor; ?>
            </ul>
        </nav>
    <?php endif; ?>
</div>

<?php require dirname(__DIR__) . '/partials/layout_end.php'; ?>
