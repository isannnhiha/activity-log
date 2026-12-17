<?php
declare(strict_types=1);

require_once dirname(__DIR__) . '/middleware/auth.php';
require_once dirname(__DIR__) . '/core/Database.php';
require_once dirname(__DIR__) . '/core/IntegrityChecker.php';
require_once dirname(__DIR__) . '/core/ActivityLogger.php';

$pageTitle = 'My Activity History';
$activeMenu = 'activities';

$pdo = Database::getConnection();
$userId = (int) $currentUser['id'];

$search = trim((string) ($_GET['search'] ?? ''));
$typeFilter = trim((string) ($_GET['type'] ?? ''));
$dateFrom = trim((string) ($_GET['date_from'] ?? ''));
$dateTo = trim((string) ($_GET['date_to'] ?? ''));
$page = max(1, (int) ($_GET['page'] ?? 1));
$perPage = 15;
$offset = ($page - 1) * $perPage;

$where = ['user_id = :uid'];
$params = [':uid' => $userId];

if ($search !== '') {
    $where[] = '(activity_type LIKE :search OR description LIKE :search OR ip_address LIKE :search)';
    $params[':search'] = '%' . $search . '%';
}
if ($typeFilter !== '') {
    $where[] = 'activity_type = :type';
    $params[':type'] = $typeFilter;
}
if ($dateFrom !== '') {
    $where[] = 'DATE(created_at) >= :date_from';
    $params[':date_from'] = $dateFrom;
}
if ($dateTo !== '') {
    $where[] = 'DATE(created_at) <= :date_to';
    $params[':date_to'] = $dateTo;
}

$whereSql = implode(' AND ', $where);

$countStmt = $pdo->prepare("SELECT COUNT(*) FROM activity_logs WHERE $whereSql");
$countStmt->execute($params);
$totalRows = (int) $countStmt->fetchColumn();
$totalPages = max(1, (int) ceil($totalRows / $perPage));

$sql = "SELECT * FROM activity_logs WHERE $whereSql ORDER BY chain_seq DESC, id DESC LIMIT :limit OFFSET :offset";
$stmt = $pdo->prepare($sql);
foreach ($params as $k => $v) {
    $stmt->bindValue($k, $v);
}
$stmt->bindValue(':limit', $perPage, PDO::PARAM_INT);
$stmt->bindValue(':offset', $offset, PDO::PARAM_INT);
$stmt->execute();
$logs = $stmt->fetchAll();

$checker = new IntegrityChecker($pdo);

require dirname(__DIR__) . '/partials/layout_start.php';
?>

<div class="cyber-card p-3 mb-4">
    <form method="get" class="row g-2 align-items-end">
        <div class="col-md-4">
            <label class="form-label small text-muted">Pencarian</label>
            <input type="text" name="search" class="form-control form-control-sm" value="<?= e($search) ?>" placeholder="Cari deskripsi, tipe, atau IP...">
        </div>
        <div class="col-md-3">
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
            <label class="form-label small text-muted">Sampai</label>
            <input type="date" name="date_to" class="form-control form-control-sm" value="<?= e($dateTo) ?>">
        </div>
        <div class="col-md-1 d-grid">
            <button type="submit" class="btn btn-sm btn-primary"><i class="bi bi-funnel"></i> Filter</button>
        </div>
    </form>
</div>

<div class="cyber-card p-3">
    <div class="d-flex justify-content-between align-items-center mb-3">
        <span class="small text-muted">Menampilkan <?= count($logs) ?> dari <?= number_format($totalRows) ?> aktivitas Anda</span>
        <span class="badge badge-status-info"><i class="bi bi-lock me-1"></i> Read-Only Cryptographic Ledger</span>
    </div>

    <div class="table-responsive">
        <table class="table table-cyber table-hover">
            <thead>
                <tr>
                    <th>ID / Seq</th>
                    <th>Activity</th>
                    <th>Description</th>
                    <th>IP Address</th>
                    <th>Timestamp</th>
                    <th>Current Hash</th>
                    <th>Hash Status</th>
                    <th>Detail</th>
                </tr>
            </thead>
            <tbody>
                <?php if (empty($logs)): ?>
                    <tr><td colspan="8" class="text-center text-muted py-4">Tidak ada log yang sesuai filter.</td></tr>
                <?php else: ?>
                    <?php foreach ($logs as $log): ?>
                        <?php $verif = $checker->verifySingleLogContext($log); ?>
                        <tr>
                            <td class="font-mono">#<?= (int) $log['id'] ?> <small class="text-muted">(S<?= (int) $log['chain_seq'] ?>)</small></td>
                            <td><span class="badge badge-status-info"><?= e($log['activity_type']) ?></span></td>
                            <td class="small" style="max-width: 280px;"><?= e($log['description']) ?></td>
                            <td class="font-mono small"><?= e($log['ip_address']) ?></td>
                            <td class="small text-muted"><?= e(formatDateTime((string) $log['created_at'])) ?></td>
                            <td class="font-mono small text-info"><?= e(shortHash((string) $log['current_hash'])) ?></td>
                            <td>
                                <span class="badge <?= $verif['status'] === 'VALID' ? 'badge-status-valid' : 'badge-status-tampered' ?>">
                                    <?= e($verif['status']) ?>
                                </span>
                            </td>
                            <td>
                                <a href="<?= e(url('user/activity-detail.php?id=' . (int) $log['id'])) ?>" class="btn btn-sm btn-outline-info">
                                    <i class="bi bi-search"></i> Detail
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
            <ul class="pagination pagination-sm justify-content-end mb-0">
                <?php for ($p = 1; $p <= $totalPages; $p++): ?>
                    <?php
                        $qs = http_build_query([
                            'search' => $search,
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
