<?php
declare(strict_types=1);

require_once dirname(__DIR__) . '/middleware/admin.php';
require_once dirname(__DIR__) . '/core/Database.php';
require_once dirname(__DIR__) . '/core/HashEngine.php';
require_once dirname(__DIR__) . '/core/IntegrityChecker.php';

$pageTitle = 'Hash Chain Explorer';
$activeMenu = 'hash-explorer';

$pdo = Database::getConnection();
$checker = new IntegrityChecker($pdo);

$mode = ($_GET['mode'] ?? 'snapshot') === 'live' ? 'live' : 'snapshot';
$limit = max(10, min(100, (int) ($_GET['limit'] ?? 30)));
$order = ($_GET['order'] ?? 'asc') === 'desc' ? 'DESC' : 'ASC';

$lastReport = $checker->getLatestReport();
$liveResult = $checker->runVerification(null, false, false);

// Map node validity according to mode:
// - 'live': every log shows real-time VALID / TAMPERED / CHAIN_BROKEN
// - 'snapshot': logs verified on or before last saved audit report show VALID/TAMPERED;
//               logs created after the last audit (or if never audited) show PENDING (yellow)
$lastCheckedAt = $lastReport['checked_at'] ?? null;

$stmt = $pdo->prepare(
    "SELECT al.*, u.username
     FROM activity_logs al
     LEFT JOIN users u ON u.id = al.user_id
     ORDER BY al.chain_seq $order, al.id $order
     LIMIT :limit"
);
$stmt->bindValue(':limit', $limit, PDO::PARAM_INT);
$stmt->execute();
$nodes = $stmt->fetchAll();

require dirname(__DIR__) . '/partials/layout_start.php';
?>

<div class="cyber-card p-3 mb-4">
    <div class="d-flex flex-wrap justify-content-between align-items-center gap-3">
        <div>
            <h6 class="fw-semibold text-white mb-1"><i class="bi bi-diagram-3 text-info me-2"></i>Visualisasi Rantai Hash SHA-256</h6>
            <div class="d-flex flex-wrap gap-3 small mt-1">
                <span><span class="badge badge-status-valid me-1">&nbsp;</span> Hijau: Valid</span>
                <span><span class="badge badge-status-tampered me-1">&nbsp;</span> Merah: Terindikasi Manipulasi / Putus</span>
                <span><span class="badge badge-status-pending me-1">&nbsp;</span> Kuning: Belum Diaudit Sejak Pemeriksaan Terakhir</span>
            </div>
        </div>
        <div class="d-flex flex-wrap gap-2">
            <a href="<?= e(url('admin/hash-explorer.php?mode=snapshot&order=' . strtolower($order) . '&limit=' . $limit)) ?>"
               class="btn btn-sm <?= $mode === 'snapshot' ? 'btn-info' : 'btn-outline-info' ?>">
                Audit Snapshot View
            </a>
            <a href="<?= e(url('admin/hash-explorer.php?mode=live&order=' . strtolower($order) . '&limit=' . $limit)) ?>"
               class="btn btn-sm <?= $mode === 'live' ? 'btn-primary' : 'btn-outline-primary' ?>">
                Live Verify All Nodes
            </a>
            <a href="<?= e(url('admin/hash-explorer.php?mode=' . $mode . '&order=' . ($order === 'ASC' ? 'desc' : 'asc') . '&limit=' . $limit)) ?>"
               class="btn btn-sm btn-outline-secondary">
                Order: <?= $order === 'ASC' ? 'Genesis → Latest' : 'Latest → Genesis' ?>
            </a>
        </div>
    </div>
</div>

<div class="chain-timeline pb-4">
    <?php if ($order === 'ASC'): ?>
        <div class="chain-node chain-node-genesis">
            <div class="d-flex justify-content-between align-items-center mb-2">
                <span class="badge badge-status-info px-3 py-1"><i class="bi bi-cpu me-1"></i> GENESIS BLOCK</span>
                <span class="small text-muted">Fixed Cryptographic Anchor</span>
            </div>
            <div class="hash-box mb-0"><?= e(HashEngine::getGenesisHash()) ?></div>
        </div>
    <?php endif; ?>

    <?php if (empty($nodes)): ?>
        <div class="chain-connector"><i class="bi bi-arrow-down"></i></div>
        <div class="chain-node text-center text-muted py-4">Belum ada log aktivitas dalam rantai.</div>
    <?php else: ?>
        <?php foreach ($nodes as $idx => $node): ?>
            <?php
                $logId = (int) $node['id'];
                $liveInfo = $liveResult['log_statuses'][$logId] ?? [
                    'status' => IntegrityChecker::STATUS_UNKNOWN,
                    'prev_matches' => false,
                    'hash_matches' => false,
                    'computed_hash' => '',
                    'errors' => [],
                ];

                $isPending = ($mode === 'snapshot') && ($lastCheckedAt === null || $node['created_at'] > $lastCheckedAt);

                if ($isPending) {
                    $nodeCss = 'chain-node-pending';
                    $badgeCss = 'badge-status-pending';
                    $label = 'PENDING AUDIT';
                } elseif ($liveInfo['status'] === IntegrityChecker::STATUS_VALID) {
                    $nodeCss = 'chain-node-valid';
                    $badgeCss = 'badge-status-valid';
                    $label = 'VALID';
                } else {
                    $nodeCss = 'chain-node-tampered';
                    $badgeCss = 'badge-status-tampered';
                    $label = (string) $liveInfo['status'];
                }

                $linkBroken = ($order === 'ASC' && !$liveInfo['prev_matches']);
            ?>

            <?php if ($order === 'ASC' || $idx > 0): ?>
                <div class="chain-connector <?= $linkBroken ? 'broken' : '' ?>">
                    <span style="font-size: 0.72rem;" class="font-mono"><?= $linkBroken ? 'CHAIN BROKEN ✕' : 'SHA-256 LINK' ?></span>
                    <i class="bi <?= $order === 'ASC' ? 'bi-arrow-down-circle' : 'bi-arrow-up-circle' ?>"></i>
                </div>
            <?php endif; ?>

            <div class="chain-node <?= $nodeCss ?>">
                <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-2">
                    <div class="d-flex align-items-center gap-2">
                        <span class="fw-bold text-white font-mono">LOG #<?= $logId ?></span>
                        <span class="text-muted small font-mono">(Seq #<?= (int) $node['chain_seq'] ?>)</span>
                        <span class="badge badge-status-info"><?= e($node['activity_type']) ?></span>
                    </div>
                    <div class="d-flex align-items-center gap-2">
                        <span class="small text-muted"><?= e(formatDateTime((string) $node['created_at'])) ?></span>
                        <span class="badge <?= $badgeCss ?>"><?= e($label) ?></span>
                    </div>
                </div>

                <div class="small text-light mb-2">
                    <strong class="text-muted">Actor:</strong> <?= e($node['username'] ?? 'Guest/System') ?> &mdash;
                    <?= e($node['description']) ?>
                </div>

                <div class="row g-2 mb-2">
                    <div class="col-md-6">
                        <div class="text-muted" style="font-size: 0.72rem;">Previous Hash</div>
                        <div class="hash-box py-1 px-2" style="font-size: 0.74rem;"><?= e($node['previous_hash']) ?></div>
                    </div>
                    <div class="col-md-6">
                        <div class="text-muted" style="font-size: 0.72rem;">Current Hash</div>
                        <div class="hash-box py-1 px-2" style="font-size: 0.74rem;"><?= e($node['current_hash']) ?></div>
                    </div>
                </div>

                <?php if (!$isPending && !empty($liveInfo['errors'])): ?>
                    <div class="alert alert-danger py-2 px-3 small mb-2 border-0">
                        <?php foreach ($liveInfo['errors'] as $err): ?>
                            <div><i class="bi bi-exclamation-triangle me-1"></i><?= e($err) ?></div>
                        <?php endforeach; ?>
                    </div>
                <?php endif; ?>

                <div class="d-flex justify-content-end gap-2">
                    <button type="button"
                            class="btn btn-sm btn-outline-info"
                            data-bs-toggle="modal"
                            data-bs-target="#nodeDetailModal"
                            data-node-id="<?= $logId ?>"
                            data-node-seq="<?= (int) $node['chain_seq'] ?>"
                            data-node-type="<?= e($node['activity_type']) ?>"
                            data-node-user="<?= e($node['username'] ?? 'Guest/System') ?>"
                            data-node-ip="<?= e($node['ip_address']) ?>"
                            data-node-time="<?= e($node['created_at']) ?>"
                            data-node-desc="<?= e($node['description']) ?>"
                            data-node-prev="<?= e($node['previous_hash']) ?>"
                            data-node-curr="<?= e($node['current_hash']) ?>"
                            data-node-comp="<?= e($liveInfo['computed_hash']) ?>"
                            data-node-status="<?= e($label) ?>">
                        <i class="bi bi-info-circle me-1"></i> Quick Inspect
                    </button>
                    <a href="<?= e(url('admin/activity-detail.php?id=' . $logId)) ?>" class="btn btn-sm btn-outline-secondary">
                        Full Page <i class="bi bi-box-arrow-up-right ms-1"></i>
                    </a>
                </div>
            </div>
        <?php endforeach; ?>
    <?php endif; ?>

    <?php if ($order === 'DESC'): ?>
        <div class="chain-connector"><i class="bi bi-arrow-up-circle"></i></div>
        <div class="chain-node chain-node-genesis">
            <div class="d-flex justify-content-between align-items-center mb-2">
                <span class="badge badge-status-info px-3 py-1"><i class="bi bi-cpu me-1"></i> GENESIS BLOCK</span>
                <span class="small text-muted">Fixed Cryptographic Anchor</span>
            </div>
            <div class="hash-box mb-0"><?= e(HashEngine::getGenesisHash()) ?></div>
        </div>
    <?php endif; ?>
</div>

<!-- Node Detail Modal -->
<div class="modal fade" id="nodeDetailModal" tabindex="-1" aria-hidden="true">
    <div class="modal-dialog modal-lg modal-dialog-centered">
        <div class="modal-content">
            <div class="modal-header">
                <h5 class="modal-title fw-bold">Detail Node <span id="mNodeId" class="text-info font-mono"></span></h5>
                <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button>
            </div>
            <div class="modal-body">
                <div class="row g-2 small mb-3">
                    <div class="col-md-4"><span class="text-muted">Activity:</span> <strong id="mNodeType"></strong></div>
                    <div class="col-md-4"><span class="text-muted">User:</span> <strong id="mNodeUser"></strong></div>
                    <div class="col-md-4"><span class="text-muted">Status:</span> <strong id="mNodeStatus"></strong></div>
                    <div class="col-md-6"><span class="text-muted">IP Address:</span> <code id="mNodeIp"></code></div>
                    <div class="col-md-6"><span class="text-muted">Timestamp:</span> <code id="mNodeTime"></code></div>
                    <div class="col-12"><span class="text-muted">Description:</span> <div id="mNodeDesc" class="mt-1 p-2 bg-dark rounded"></div></div>
                </div>
                <div class="mb-2">
                    <label class="small text-muted">Previous Hash</label>
                    <div id="mNodePrev" class="hash-box"></div>
                </div>
                <div class="mb-2">
                    <label class="small text-muted">Stored Current Hash</label>
                    <div id="mNodeCurr" class="hash-box"></div>
                </div>
                <div>
                    <label class="small text-muted">Recomputed Hash (SHA-256)</label>
                    <div id="mNodeComp" class="hash-box"></div>
                </div>
            </div>
        </div>
    </div>
</div>

<script>
document.addEventListener('DOMContentLoaded', () => {
    const modal = document.getElementById('nodeDetailModal');
    if (!modal) return;
    modal.addEventListener('show.bs.modal', (event) => {
        const btn = event.relatedTarget;
        document.getElementById('mNodeId').textContent = '#' + btn.getAttribute('data-node-id') + ' (Seq #' + btn.getAttribute('data-node-seq') + ')';
        document.getElementById('mNodeType').textContent = btn.getAttribute('data-node-type');
        document.getElementById('mNodeUser').textContent = btn.getAttribute('data-node-user');
        document.getElementById('mNodeStatus').textContent = btn.getAttribute('data-node-status');
        document.getElementById('mNodeIp').textContent = btn.getAttribute('data-node-ip');
        document.getElementById('mNodeTime').textContent = btn.getAttribute('data-node-time');
        document.getElementById('mNodeDesc').textContent = btn.getAttribute('data-node-desc');
        document.getElementById('mNodePrev').textContent = btn.getAttribute('data-node-prev');
        document.getElementById('mNodeCurr').textContent = btn.getAttribute('data-node-curr');
        document.getElementById('mNodeComp').textContent = btn.getAttribute('data-node-comp');
    });
});
</script>

<?php require dirname(__DIR__) . '/partials/layout_end.php'; ?>
