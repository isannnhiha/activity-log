<?php
declare(strict_types=1);

require_once dirname(__DIR__) . '/middleware/admin.php';
require_once dirname(__DIR__) . '/core/Database.php';
require_once dirname(__DIR__) . '/core/SecurityMonitor.php';
require_once dirname(__DIR__) . '/core/ActivityLogger.php';

$pageTitle = 'Security Alerts';
$activeMenu = 'alerts';

$pdo = Database::getConnection();
$monitor = new SecurityMonitor($pdo);

if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'review_alert') {
    requireCsrf();
    $alertId = (int) ($_POST['alert_id'] ?? 0);
    $notes = trim((string) ($_POST['review_notes'] ?? ''));

    if ($alertId > 0 && $monitor->markReviewed($alertId, (int) $currentUser['id'], $notes)) {
        logActivity(
            ActivityLogger::TYPE_REVIEW_ALERT,
            sprintf('Administrator "%s" marked security alert #%d as REVIEWED', $currentUser['username'], $alertId),
            (int) $currentUser['id'],
            $pdo,
            false
        );
        setFlash('success', sprintf('Security alert #%d telah ditandai sebagai REVIEWED. Activity log tetap tidak diubah.', $alertId));
    } else {
        setFlash('danger', 'Gagal memperbarui status alert.');
    }
    redirect('admin/alerts.php');
}

$statusFilter = trim((string) ($_GET['status'] ?? ''));
$severityFilter = trim((string) ($_GET['severity'] ?? ''));
$search = trim((string) ($_GET['search'] ?? ''));
$page = max(1, (int) ($_GET['page'] ?? 1));
$perPage = 15;
$offset = ($page - 1) * $perPage;

$filters = [
    'status' => $statusFilter,
    'severity' => $severityFilter,
    'search' => $search,
];

$totalRows = $monitor->countAlerts($filters);
$totalPages = max(1, (int) ceil($totalRows / $perPage));
$alerts = $monitor->getAlerts($filters, $perPage, $offset);

require dirname(__DIR__) . '/partials/layout_start.php';
?>

<div class="cyber-card p-3 mb-4">
    <form method="get" class="row g-2 align-items-end">
        <div class="col-md-4">
            <label class="form-label small text-muted">Pencarian</label>
            <input type="text" name="search" class="form-control form-control-sm" value="<?= e($search) ?>" placeholder="Cari tipe atau deskripsi alert...">
        </div>
        <div class="col-md-3">
            <label class="form-label small text-muted">Status</label>
            <select name="status" class="form-select form-select-sm">
                <option value="">Semua Status</option>
                <option value="OPEN" <?= $statusFilter === 'OPEN' ? 'selected' : '' ?>>OPEN</option>
                <option value="REVIEWED" <?= $statusFilter === 'REVIEWED' ? 'selected' : '' ?>>REVIEWED</option>
            </select>
        </div>
        <div class="col-md-3">
            <label class="form-label small text-muted">Severity</label>
            <select name="severity" class="form-select form-select-sm">
                <option value="">Semua Severity</option>
                <?php foreach (['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as $sev): ?>
                    <option value="<?= e($sev) ?>" <?= $severityFilter === $sev ? 'selected' : '' ?>><?= e($sev) ?></option>
                <?php endforeach; ?>
            </select>
        </div>
        <div class="col-md-2 d-grid">
            <button type="submit" class="btn btn-sm btn-primary"><i class="bi bi-funnel"></i> Filter</button>
        </div>
    </form>
</div>

<div class="cyber-card p-3">
    <div class="d-flex justify-content-between align-items-center mb-3">
        <span class="small text-muted">Total <?= number_format($totalRows) ?> security alert ditemukan</span>
        <span class="small text-info"><i class="bi bi-shield-lock me-1"></i> Meninjau alert tidak pernah mengubah atau menghapus activity_logs</span>
    </div>

    <div class="table-responsive">
        <table class="table table-cyber table-hover">
            <thead>
                <tr>
                    <th>ID</th>
                    <th>Severity</th>
                    <th>Alert Type</th>
                    <th>Description</th>
                    <th>Related Log</th>
                    <th>Created</th>
                    <th>Status</th>
                    <th>Action</th>
                </tr>
            </thead>
            <tbody>
                <?php if (empty($alerts)): ?>
                    <tr><td colspan="8" class="text-center text-muted py-4">Tidak ada security alert.</td></tr>
                <?php else: ?>
                    <?php foreach ($alerts as $alert): ?>
                        <?php
                            $sevCss = match ($alert['severity']) {
                                'CRITICAL', 'HIGH' => 'badge-status-tampered',
                                'MEDIUM' => 'badge-status-warning',
                                default => 'badge-status-info',
                            };
                        ?>
                        <tr>
                            <td class="font-mono">#<?= (int) $alert['id'] ?></td>
                            <td><span class="badge <?= $sevCss ?>"><?= e($alert['severity']) ?></span></td>
                            <td class="fw-semibold text-white small"><?= e($alert['alert_type']) ?></td>
                            <td class="small" style="max-width: 340px;">
                                <?= e($alert['description']) ?>
                                <?php if (!empty($alert['review_notes'])): ?>
                                    <div class="text-info mt-1" style="font-size: 0.75rem;">
                                        Note (<?= e($alert['reviewer_username'] ?? 'Admin') ?>): <?= e($alert['review_notes']) ?>
                                    </div>
                                <?php endif; ?>
                            </td>
                            <td class="font-mono small">
                                <?php if ($alert['related_log_id'] !== null): ?>
                                    <a href="<?= e(url('admin/activity-detail.php?id=' . (int) $alert['related_log_id'])) ?>" class="text-info text-decoration-none">
                                        Log #<?= (int) $alert['related_log_id'] ?>
                                    </a>
                                <?php else: ?>
                                    -
                                <?php endif; ?>
                            </td>
                            <td class="small text-muted"><?= e(formatDateTime((string) $alert['created_at'])) ?></td>
                            <td>
                                <span class="badge <?= $alert['status'] === 'OPEN' ? 'bg-danger' : 'badge-status-valid' ?>">
                                    <?= e($alert['status']) ?>
                                </span>
                            </td>
                            <td>
                                <?php if ($alert['status'] === 'OPEN'): ?>
                                    <button type="button"
                                            class="btn btn-sm btn-outline-success"
                                            data-bs-toggle="modal"
                                            data-bs-target="#reviewAlertModal"
                                            data-alert-id="<?= (int) $alert['id'] ?>"
                                            data-alert-type="<?= e($alert['alert_type']) ?>">
                                        <i class="bi bi-check2"></i> Review
                                    </button>
                                <?php else: ?>
                                    <span class="small text-muted">
                                        <?= e($alert['reviewer_username'] ?? 'Admin') ?>
                                    </span>
                                <?php endif; ?>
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
                    <li class="page-item <?= $p === $page ? 'active' : '' ?>">
                        <a class="page-link" href="?<?= e(http_build_query(['status' => $statusFilter, 'severity' => $severityFilter, 'search' => $search, 'page' => $p])) ?>"><?= $p ?></a>
                    </li>
                <?php endfor; ?>
            </ul>
        </nav>
    <?php endif; ?>
</div>

<!-- Review Modal -->
<div class="modal fade" id="reviewAlertModal" tabindex="-1" aria-hidden="true">
    <div class="modal-dialog modal-dialog-centered">
        <form method="post" class="modal-content">
            <?= csrfField() ?>
            <input type="hidden" name="action" value="review_alert">
            <input type="hidden" name="alert_id" id="reviewAlertId" value="">
            <div class="modal-header">
                <h5 class="modal-title">Tandai Alert Ditinjau (<span id="reviewAlertLabel" class="text-info"></span>)</h5>
                <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button>
            </div>
            <div class="modal-body">
                <label class="form-label small text-muted">Catatan Investigasi (Opsional)</label>
                <textarea name="review_notes" class="form-control" rows="3" maxlength="500" placeholder="Catat hasil investigasi atau tindakan mitigasi..."></textarea>
            </div>
            <div class="modal-footer">
                <button type="button" class="btn btn-outline-secondary" data-bs-dismiss="modal">Batal</button>
                <button type="submit" class="btn btn-success"><i class="bi bi-check2-circle me-1"></i> Tandai Reviewed</button>
            </div>
        </form>
    </div>
</div>

<script>
document.addEventListener('DOMContentLoaded', () => {
    const modal = document.getElementById('reviewAlertModal');
    if (!modal) return;
    modal.addEventListener('show.bs.modal', (event) => {
        const btn = event.relatedTarget;
        document.getElementById('reviewAlertId').value = btn.getAttribute('data-alert-id');
        document.getElementById('reviewAlertLabel').textContent = '#' + btn.getAttribute('data-alert-id') + ' - ' + btn.getAttribute('data-alert-type');
    });
});
</script>

<?php require dirname(__DIR__) . '/partials/layout_end.php'; ?>
