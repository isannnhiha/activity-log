<?php
declare(strict_types=1);

require_once dirname(__DIR__) . '/middleware/admin.php';
require_once dirname(__DIR__) . '/core/Database.php';
require_once dirname(__DIR__) . '/core/CheckpointManager.php';

$pageTitle = 'Cryptographic Checkpoints (HMAC-SHA-256)';
$activeMenu = 'checkpoints';

$pdo = Database::getConnection();
$cpManager = new CheckpointManager($pdo);

if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'create_checkpoint') {
    requireCsrf();
    $notes = trim((string) ($_POST['notes'] ?? ''));
    $res = $cpManager->createCheckpoint((int) $currentUser['id'], $notes);
    setFlash($res['success'] ? 'success' : 'danger', $res['message']);
    redirect('admin/checkpoints.php');
}

$secretStatus = $cpManager->getSecretKeyStatus();
$checkpoints = $cpManager->getCheckpointsWithVerification(50);

require dirname(__DIR__) . '/partials/layout_start.php';
?>

<div class="row g-3 mb-4">
    <div class="col-lg-7">
        <div class="cyber-card p-4 h-100">
            <h5 class="fw-bold text-white mb-2"><i class="bi bi-key text-info me-2"></i>Keamanan Checkpoint & HMAC-SHA-256</h5>
            <div class="alert <?= $secretStatus['configured'] ? 'alert-success' : 'alert-danger' ?> border-0 small mb-3">
                <i class="bi <?= $secretStatus['configured'] ? 'bi-shield-check' : 'bi-exclamation-octagon' ?> me-1"></i>
                <?= e($secretStatus['message']) ?>
            </div>
            <p class="small text-muted mb-2">
                Checkpoint menandatangani posisi akhir rantai (<code>last_log_id</code>, <code>last_chain_seq</code>, <code>last_chain_hash</code>, <code>total_logs</code>, <code>created_at</code>) menggunakan <strong>HMAC-SHA-256</strong> dengan secret key dari environment configuration.
                Tanpa secret key ini, penyerang yang memiliki akses ke database tidak dapat memalsukan tanda tangan checkpoint ketika menulis ulang seluruh rantai hash.
            </p>
            <div class="p-2 rounded bg-dark border border-warning border-opacity-25 small text-warning">
                <i class="bi bi-info-circle me-1"></i>
                <strong>Catatan Arsitektur Keamanan:</strong> Efektivitas checkpoint bergantung pada perlindungan <code>CHECKPOINT_HMAC_SECRET</code> di luar document root serta penyimpanan salinan checkpoint secara independen (misal WORM/file eksternal/server terpisah). Jika tabel <code>integrity_checkpoints</code> hanya disimpan pada database yang sama tanpa backup eksternal, penyerang dengan akses penuh database masih dapat menghapus baris checkpoint meski tidak dapat memalsukan HMAC-nya.
            </div>
        </div>
    </div>

    <div class="col-lg-5">
        <div class="cyber-card p-4 h-100">
            <h6 class="fw-semibold text-white mb-3"><i class="bi bi-plus-circle text-info me-2"></i>Buat Checkpoint Baru</h6>
            <form method="post">
                <?= csrfField() ?>
                <input type="hidden" name="action" value="create_checkpoint">
                <div class="mb-3">
                    <label class="form-label small text-muted">Catatan Checkpoint (Opsional)</label>
                    <input type="text" name="notes" class="form-control" maxlength="255" placeholder="Misal: Audit harian sebelum maintenance">
                </div>
                <button type="submit" class="btn btn-primary w-100" <?= !$secretStatus['configured'] ? 'disabled' : '' ?>>
                    <i class="bi bi-shield-lock me-1"></i> Sign & Simpan Checkpoint
                </button>
                <?php if (!$secretStatus['configured']): ?>
                    <div class="small text-danger mt-2">Konfigurasikan <code>CHECKPOINT_HMAC_SECRET</code> minimal 32 karakter terlebih dahulu.</div>
                <?php endif; ?>
            </form>
        </div>
    </div>
</div>

<div class="cyber-card p-3">
    <h6 class="fw-semibold text-white mb-3"><i class="bi bi-clock-history text-info me-2"></i>Riwayat Checkpoint & Verifikasi Live</h6>
    <div class="table-responsive">
        <table class="table table-cyber table-hover">
            <thead>
                <tr>
                    <th>ID</th>
                    <th>Anchored Log</th>
                    <th>Total Logs</th>
                    <th>Last Chain Hash</th>
                    <th>HMAC-SHA-256 Signature</th>
                    <th>Created By</th>
                    <th>Timestamp</th>
                    <th>Status Verifikasi</th>
                </tr>
            </thead>
            <tbody>
                <?php if (empty($checkpoints)): ?>
                    <tr><td colspan="8" class="text-center text-muted py-4">Belum ada checkpoint tersimpan.</td></tr>
                <?php else: ?>
                    <?php foreach ($checkpoints as $cp): ?>
                        <?php
                            $v = $cp['verification'];
                            $st = (string) $v['status'];
                            $badgeCss = match ($st) {
                                'VALID' => 'badge-status-valid',
                                'MISMATCH' => 'badge-status-tampered',
                                default => 'badge-status-pending',
                            };
                        ?>
                        <tr>
                            <td class="font-mono">#<?= (int) $cp['id'] ?></td>
                            <td class="font-mono">Log #<?= (int) $cp['last_log_id'] ?> <small class="text-muted">(S<?= (int) $cp['last_chain_seq'] ?>)</small></td>
                            <td class="font-mono"><?= (int) $cp['total_logs'] ?></td>
                            <td class="font-mono small text-info" title="<?= e($cp['last_chain_hash']) ?>"><?= e(shortHash((string) $cp['last_chain_hash'])) ?></td>
                            <td class="font-mono small text-muted" title="<?= e($cp['hmac_signature']) ?>"><?= e(shortHash((string) $cp['hmac_signature'])) ?></td>
                            <td><?= e($cp['creator_username'] ?? 'System') ?></td>
                            <td class="small text-muted"><?= e(formatDateTime((string) $cp['created_at'])) ?></td>
                            <td>
                                <span class="badge <?= $badgeCss ?>" title="<?= e($v['reason']) ?>"><?= e($st) ?></span>
                                <div class="small text-muted mt-1" style="font-size: 0.72rem;"><?= e($v['reason']) ?></div>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                <?php endif; ?>
            </tbody>
        </table>
    </div>
</div>

<?php require dirname(__DIR__) . '/partials/layout_end.php'; ?>
