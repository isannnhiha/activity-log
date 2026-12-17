<?php
declare(strict_types=1);

require_once dirname(__DIR__) . '/middleware/admin.php';
require_once dirname(__DIR__) . '/core/Database.php';
require_once dirname(__DIR__) . '/core/IntegrityChecker.php';

$pageTitle = 'Integrity Verification Engine';
$activeMenu = 'integrity';

$pdo = Database::getConnection();
$checker = new IntegrityChecker($pdo);

$verificationResult = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'run_check') {
    requireCsrf();
    $verificationResult = $checker->runVerification((int) $currentUser['id'], true, true);
    $status = $verificationResult['overall_status'];
    if ($status === IntegrityChecker::STATUS_VALID) {
        setFlash('success', 'Pemeriksaan integritas selesai: seluruh rantai log VALID dan utuh.');
    } else {
        setFlash('danger', sprintf('Peringatan Keamanan: Status integritas %s! Periksa detail temuan di bawah.', $status));
    }
}

$latestReport = $checker->getLatestReport();
$findings = [];
$displaySummary = '';
$displayStatus = 'UNKNOWN';
$displayCheckedAt = '-';
$displayCheckpointStatus = 'NO_CHECKPOINT';
$totalChecked = 0;
$validLogs = 0;
$invalidLogs = 0;
$brokenChains = 0;

if ($verificationResult !== null) {
    $findings = $verificationResult['findings'];
    $displaySummary = $verificationResult['summary'];
    $displayStatus = $verificationResult['overall_status'];
    $displayCheckedAt = $verificationResult['checked_at'];
    $displayCheckpointStatus = $verificationResult['checkpoint_status'];
    $totalChecked = $verificationResult['total_logs_checked'];
    $validLogs = $verificationResult['valid_logs'];
    $invalidLogs = $verificationResult['invalid_logs'];
    $brokenChains = $verificationResult['broken_chains'];
} elseif ($latestReport !== null) {
    $findings = json_decode((string) ($latestReport['findings_json'] ?? '[]'), true) ?: [];
    $displaySummary = (string) $latestReport['summary'];
    $displayStatus = (string) $latestReport['overall_status'];
    $displayCheckedAt = (string) $latestReport['checked_at'];
    $displayCheckpointStatus = (string) $latestReport['checkpoint_status'];
    $totalChecked = (int) $latestReport['total_logs_checked'];
    $validLogs = (int) $latestReport['valid_logs'];
    $invalidLogs = (int) $latestReport['invalid_logs'];
    $brokenChains = (int) $latestReport['broken_chains'];
}

$isValid = ($displayStatus === IntegrityChecker::STATUS_VALID);

require dirname(__DIR__) . '/partials/layout_start.php';
?>

<div class="cyber-card p-4 mb-4">
    <div class="d-flex flex-wrap justify-content-between align-items-center gap-3">
        <div>
            <h5 class="fw-bold text-white mb-1"><i class="bi bi-shield-check text-info me-2"></i>Cryptographic Integrity Verification</h5>
            <p class="text-muted small mb-0">
                Memeriksa seluruh urutan <code>activity_logs</code> dari <code>GENESIS_HASH</code>, menghitung ulang SHA-256 setiap entri,
                memverifikasi <code>previous_hash</code>, serta mencocokkan checkpoint HMAC-SHA-256 terakhir.
                Log yang rusak tidak pernah diperbaiki atau ditimpa secara otomatis.
            </p>
        </div>
        <form method="post">
            <?= csrfField() ?>
            <input type="hidden" name="action" value="run_check">
            <button type="submit" class="btn btn-primary px-4">
                <i class="bi bi-play-circle me-1"></i> Jalankan Pemeriksaan Lengkap
            </button>
        </form>
    </div>
</div>

<?php if ($verificationResult !== null || $latestReport !== null): ?>
    <div class="row g-3 mb-4">
        <div class="col-md-3">
            <div class="cyber-card stat-card <?= $isValid ? 'stat-green' : 'stat-red' ?> h-100">
                <div class="stat-label">Status Integritas</div>
                <div class="mt-2">
                    <span class="badge <?= $isValid ? 'badge-status-valid' : 'badge-status-tampered' ?> fs-6 px-3 py-2">
                        <?= e($displayStatus) ?>
                    </span>
                </div>
                <div class="text-muted small mt-2">Checked: <?= e(formatDateTime($displayCheckedAt)) ?></div>
            </div>
        </div>
        <div class="col-md-3">
            <div class="cyber-card stat-card h-100">
                <div class="stat-label">Log Diperiksa / Valid</div>
                <div class="stat-value mt-1"><?= number_format($validLogs) ?> <span class="fs-6 text-muted">/ <?= number_format($totalChecked) ?></span></div>
                <div class="text-muted small mt-1">Checkpoint: <strong><?= e($displayCheckpointStatus) ?></strong></div>
            </div>
        </div>
        <div class="col-md-3">
            <div class="cyber-card stat-card stat-red h-100">
                <div class="stat-label">Hash Tidak Valid</div>
                <div class="stat-value mt-1 <?= $invalidLogs > 0 ? 'text-danger' : 'text-white' ?>"><?= number_format($invalidLogs) ?></div>
            </div>
        </div>
        <div class="col-md-3">
            <div class="cyber-card stat-card stat-amber h-100">
                <div class="stat-label">Rantai Terputus</div>
                <div class="stat-value mt-1 <?= $brokenChains > 0 ? 'text-danger' : 'text-white' ?>"><?= number_format($brokenChains) ?></div>
            </div>
        </div>
    </div>

    <div class="cyber-card p-4">
        <h6 class="fw-semibold text-white mb-2">Kesimpulan Pemeriksaan</h6>
        <div class="alert <?= $isValid ? 'alert-success' : 'alert-danger' ?> border-0 mb-4">
            <?= e($displaySummary) ?>
        </div>

        <h6 class="fw-semibold text-white mb-3">Detail Temuan Manipulasi (<?= count($findings) ?>)</h6>
        <?php if (empty($findings)): ?>
            <div class="text-center text-success py-4">
                <i class="bi bi-check-circle fs-2 d-block mb-2"></i>
                Tidak ditemukan anomali data, celah urutan, atau pemutusan rantai hash.
            </div>
        <?php else: ?>
            <div class="d-flex flex-column gap-3">
                <?php foreach ($findings as $f): ?>
                    <div class="p-3 rounded border border-danger border-opacity-50 bg-danger bg-opacity-10">
                        <div class="d-flex flex-wrap justify-content-between align-items-center mb-2 gap-2">
                            <div>
                                <span class="badge badge-status-tampered me-2"><?= e($f['error_type'] ?? 'TAMPERED') ?></span>
                                <strong class="text-white font-mono">Log ID #<?= e((string) ($f['log_id'] ?? '?')) ?> (Seq #<?= e((string) ($f['chain_seq'] ?? '?')) ?>)</strong>
                            </div>
                            <span class="small text-muted"><?= e($f['created_at'] ?? $displayCheckedAt) ?></span>
                        </div>
                        <ul class="small text-warning mb-3">
                            <?php foreach (($f['reasons'] ?? []) as $reason): ?>
                                <li><?= e($reason) ?></li>
                            <?php endforeach; ?>
                        </ul>
                        <?php if (!empty($f['stored_hash']) || !empty($f['computed_hash'])): ?>
                            <div class="row g-2">
                                <div class="col-md-6">
                                    <div class="small text-muted">Hash Tersimpan (Database)</div>
                                    <div class="hash-box text-danger"><?= e($f['stored_hash'] ?: '-') ?></div>
                                </div>
                                <div class="col-md-6">
                                    <div class="small text-muted">Hash Hasil Perhitungan Ulang</div>
                                    <div class="hash-box text-success"><?= e($f['computed_hash'] ?: '-') ?></div>
                                </div>
                            </div>
                        <?php endif; ?>
                    </div>
                <?php endforeach; ?>
            </div>
        <?php endif; ?>
    </div>
<?php else: ?>
    <div class="cyber-card p-5 text-center text-muted">
        <i class="bi bi-shield-slash fs-1 d-block mb-2 text-info"></i>
        Belum pernah ada pemeriksaan integritas yang disimpan. Klik <strong>Jalankan Pemeriksaan Lengkap</strong> untuk memulai audit pertama.
    </div>
<?php endif; ?>

<?php require dirname(__DIR__) . '/partials/layout_end.php'; ?>
