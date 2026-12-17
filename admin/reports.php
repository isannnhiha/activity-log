<?php
declare(strict_types=1);

require_once dirname(__DIR__) . '/middleware/admin.php';
require_once dirname(__DIR__) . '/core/Database.php';
require_once dirname(__DIR__) . '/core/IntegrityChecker.php';
require_once dirname(__DIR__) . '/core/ActivityLogger.php';
require_once dirname(__DIR__) . '/core/SimplePdf.php';

$pdo = Database::getConnection();
$checker = new IntegrityChecker($pdo);

// Handle CSV / PDF Exports before sending any HTML
if (isset($_GET['export'], $_GET['id'])) {
    $reportId = (int) $_GET['id'];
    $format = strtolower(trim((string) $_GET['export']));
    $report = $checker->getReportById($reportId);

    if (!$report) {
        setFlash('danger', 'Audit report tidak ditemukan.');
        redirect('admin/reports.php');
    }

    $findings = json_decode((string) ($report['findings_json'] ?? '[]'), true) ?: [];

    if ($format === 'csv') {
        logActivity(
            ActivityLogger::TYPE_EXPORT_REPORT,
            sprintf('Administrator "%s" exported Audit Report #%d as CSV', $currentUser['username'], $reportId),
            (int) $currentUser['id'],
            $pdo,
            false
        );

        $filename = sprintf('audit_report_%d_%s.csv', $reportId, date('Ymd_His'));
        header('Content-Type: text/csv; charset=UTF-8');
        header('Content-Disposition: attachment; filename="' . $filename . '"');
        $out = fopen('php://output', 'w');
        fprintf($out, "\xEF\xBB\xBF");
        fputcsv($out, ['Report ID', 'Checked At', 'Checked By', 'Total Logs', 'Valid Logs', 'Invalid Logs', 'Broken Chains', 'Checkpoint Status', 'Overall Status', 'Summary']);
        fputcsv($out, [
            $report['id'],
            $report['checked_at'],
            $report['checker_username'] ?? 'System',
            $report['total_logs_checked'],
            $report['valid_logs'],
            $report['invalid_logs'],
            $report['broken_chains'],
            $report['checkpoint_status'],
            $report['overall_status'],
            $report['summary'],
        ]);
        fputcsv($out, []);
        fputcsv($out, ['Finding Log ID', 'Chain Seq', 'Error Type', 'Stored Hash', 'Computed Hash', 'Reasons']);
        foreach ($findings as $f) {
            fputcsv($out, [
                $f['log_id'] ?? '',
                $f['chain_seq'] ?? '',
                $f['error_type'] ?? '',
                $f['stored_hash'] ?? '',
                $f['computed_hash'] ?? '',
                implode('; ', $f['reasons'] ?? []),
            ]);
        }
        fclose($out);
        exit;
    }

    if ($format === 'pdf') {
        logActivity(
            ActivityLogger::TYPE_EXPORT_REPORT,
            sprintf('Administrator "%s" exported Audit Report #%d as PDF', $currentUser['username'], $reportId),
            (int) $currentUser['id'],
            $pdo,
            false
        );

        $pdf = new SimplePdf();
        $pdf->setTitle('Audit Report #' . $reportId);
        $pdf->addPage();
        $pdf->addHeading('CRYPTOGRAPHIC AUDIT REPORT #' . $reportId);
        $pdf->addKeyValue('Tanggal Pemeriksaan', (string) $report['checked_at']);
        $pdf->addKeyValue('Diperiksa Oleh', (string) ($report['checker_username'] ?? 'System'));
        $pdf->addKeyValue('Total Log Diperiksa', (string) $report['total_logs_checked']);
        $pdf->addKeyValue('Jumlah Log Valid', (string) $report['valid_logs']);
        $pdf->addKeyValue('Jumlah Log Tidak Valid', (string) $report['invalid_logs'], ((int) $report['invalid_logs']) > 0);
        $pdf->addKeyValue('Jumlah Rantai Terputus', (string) $report['broken_chains'], ((int) $report['broken_chains']) > 0);
        $pdf->addKeyValue('Checkpoint Status', (string) $report['checkpoint_status'], $report['checkpoint_status'] === 'MISMATCH');
        $pdf->addKeyValue('Status Keseluruhan', (string) $report['overall_status'], $report['overall_status'] !== 'VALID');
        $pdf->addKeyValue('Durasi Verifikasi', ((int) $report['duration_ms']) . ' ms');

        $pdf->addSpacer(8);
        $pdf->addHeading('KESIMPULAN PEMERIKSAAN');
        $pdf->addParagraph((string) $report['summary']);

        $pdf->addSpacer(8);
        $pdf->addHeading('DETAIL TEMUAN (' . count($findings) . ')');
        if (empty($findings)) {
            $pdf->addParagraph('Tidak ada indikasi manipulasi atau pemutusan rantai hash SHA-256.');
        } else {
            foreach ($findings as $idx => $f) {
                $pdf->addKeyValue('Temuan #' . ($idx + 1), sprintf('Log ID #%s (Seq #%s) - %s', (string) ($f['log_id'] ?? '?'), (string) ($f['chain_seq'] ?? '?'), (string) ($f['error_type'] ?? 'TAMPERED')), true);
                $pdf->addKeyValue('Stored Hash', (string) ($f['stored_hash'] ?: '-'));
                $pdf->addKeyValue('Computed Hash', (string) ($f['computed_hash'] ?: '-'));
                $pdf->addParagraph('Alasan: ' . implode(' | ', $f['reasons'] ?? []));
                $pdf->addSpacer(4);
            }
        }

        $binary = $pdf->output();
        $filename = sprintf('audit_report_%d_%s.pdf', $reportId, date('Ymd_His'));
        header('Content-Type: application/pdf');
        header('Content-Disposition: attachment; filename="' . $filename . '"');
        header('Content-Length: ' . strlen($binary));
        echo $binary;
        exit;
    }
}

// Generate new report via actual verification run
if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'generate_report') {
    requireCsrf();
    $res = $checker->runVerification((int) $currentUser['id'], true, true);
    setFlash(
        $res['overall_status'] === IntegrityChecker::STATUS_VALID ? 'success' : 'danger',
        sprintf('Audit Report #%d dibuat dari verifikasi aktual (Status: %s).', (int) $res['report_id'], $res['overall_status'])
    );
    redirect('admin/reports.php?view=' . (int) $res['report_id']);
}

$pageTitle = 'Audit Reports';
$activeMenu = 'reports';

$reports = $checker->getReports(50, 0);
$viewId = (int) ($_GET['view'] ?? ($reports[0]['id'] ?? 0));
$selectedReport = $viewId > 0 ? $checker->getReportById($viewId) : null;
$selectedFindings = $selectedReport ? (json_decode((string) ($selectedReport['findings_json'] ?? '[]'), true) ?: []) : [];

require dirname(__DIR__) . '/partials/layout_start.php';
?>

<div class="cyber-card p-3 mb-4">
    <div class="d-flex flex-wrap justify-content-between align-items-center gap-3">
        <div>
            <h6 class="fw-semibold text-white mb-1"><i class="bi bi-file-earmark-check text-info me-2"></i>Laporan Audit Integritas Kriptografis</h6>
            <p class="text-muted small mb-0">Seluruh laporan dihasilkan langsung dari eksekusi <code>IntegrityChecker::runVerification()</code> terhadap database aktual.</p>
        </div>
        <form method="post">
            <?= csrfField() ?>
            <input type="hidden" name="action" value="generate_report">
            <button type="submit" class="btn btn-primary">
                <i class="bi bi-plus-lg me-1"></i> Buat Laporan Audit Baru
            </button>
        </form>
    </div>
</div>

<?php if ($selectedReport): ?>
    <div class="cyber-card p-4 mb-4">
        <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-3">
            <div>
                <h5 class="fw-bold text-white mb-1">Audit Report #<?= (int) $selectedReport['id'] ?></h5>
                <div class="small text-muted">
                    Checked at <?= e(formatDateTime((string) $selectedReport['checked_at'])) ?>
                    by <?= e($selectedReport['checker_username'] ?? 'System') ?>
                    (<?= (int) $selectedReport['duration_ms'] ?> ms)
                </div>
            </div>
            <div class="d-flex gap-2">
                <a href="<?= e(url('admin/reports.php?export=csv&id=' . (int) $selectedReport['id'])) ?>" class="btn btn-sm btn-outline-success">
                    <i class="bi bi-filetype-csv me-1"></i> Export CSV
                </a>
                <a href="<?= e(url('admin/reports.php?export=pdf&id=' . (int) $selectedReport['id'])) ?>" class="btn btn-sm btn-outline-danger">
                    <i class="bi bi-filetype-pdf me-1"></i> Export PDF
                </a>
            </div>
        </div>

        <div class="row g-3 mb-3">
            <div class="col-6 col-md-2">
                <div class="p-2 rounded bg-dark border border-secondary border-opacity-25">
                    <div class="small text-muted">Total Log</div>
                    <div class="fw-bold fs-5 text-white"><?= (int) $selectedReport['total_logs_checked'] ?></div>
                </div>
            </div>
            <div class="col-6 col-md-2">
                <div class="p-2 rounded bg-dark border border-secondary border-opacity-25">
                    <div class="small text-muted">Log Valid</div>
                    <div class="fw-bold fs-5 text-success"><?= (int) $selectedReport['valid_logs'] ?></div>
                </div>
            </div>
            <div class="col-6 col-md-2">
                <div class="p-2 rounded bg-dark border border-secondary border-opacity-25">
                    <div class="small text-muted">Invalid Logs</div>
                    <div class="fw-bold fs-5 <?= (int) $selectedReport['invalid_logs'] > 0 ? 'text-danger' : 'text-white' ?>"><?= (int) $selectedReport['invalid_logs'] ?></div>
                </div>
            </div>
            <div class="col-6 col-md-2">
                <div class="p-2 rounded bg-dark border border-secondary border-opacity-25">
                    <div class="small text-muted">Broken Chains</div>
                    <div class="fw-bold fs-5 <?= (int) $selectedReport['broken_chains'] > 0 ? 'text-danger' : 'text-white' ?>"><?= (int) $selectedReport['broken_chains'] ?></div>
                </div>
            </div>
            <div class="col-6 col-md-2">
                <div class="p-2 rounded bg-dark border border-secondary border-opacity-25">
                    <div class="small text-muted">Checkpoint</div>
                    <div class="fw-bold small text-info mt-1"><?= e($selectedReport['checkpoint_status']) ?></div>
                </div>
            </div>
            <div class="col-6 col-md-2">
                <div class="p-2 rounded bg-dark border border-secondary border-opacity-25">
                    <div class="small text-muted">Kesimpulan</div>
                    <span class="badge <?= $selectedReport['overall_status'] === 'VALID' ? 'badge-status-valid' : 'badge-status-tampered' ?> mt-1">
                        <?= e($selectedReport['overall_status']) ?>
                    </span>
                </div>
            </div>
        </div>

        <div class="alert <?= $selectedReport['overall_status'] === 'VALID' ? 'alert-success' : 'alert-danger' ?> border-0 small mb-0">
            <strong>Ringkasan:</strong> <?= e($selectedReport['summary']) ?>
        </div>
    </div>
<?php endif; ?>

<div class="cyber-card p-3">
    <h6 class="fw-semibold text-white mb-3">Riwayat Pemeriksaan</h6>
    <div class="table-responsive">
        <table class="table table-cyber table-hover">
            <thead>
                <tr>
                    <th>ID</th>
                    <th>Tanggal Pemeriksaan</th>
                    <th>Total</th>
                    <th>Valid</th>
                    <th>Invalid</th>
                    <th>Broken</th>
                    <th>Checkpoint</th>
                    <th>Status</th>
                    <th>Aksi</th>
                </tr>
            </thead>
            <tbody>
                <?php if (empty($reports)): ?>
                    <tr><td colspan="9" class="text-center text-muted py-4">Belum ada laporan audit.</td></tr>
                <?php else: ?>
                    <?php foreach ($reports as $r): ?>
                        <tr>
                            <td class="font-mono">#<?= (int) $r['id'] ?></td>
                            <td class="small"><?= e(formatDateTime((string) $r['checked_at'])) ?></td>
                            <td class="font-mono"><?= (int) $r['total_logs_checked'] ?></td>
                            <td class="font-mono text-success"><?= (int) $r['valid_logs'] ?></td>
                            <td class="font-mono <?= (int) $r['invalid_logs'] > 0 ? 'text-danger' : '' ?>"><?= (int) $r['invalid_logs'] ?></td>
                            <td class="font-mono <?= (int) $r['broken_chains'] > 0 ? 'text-danger' : '' ?>"><?= (int) $r['broken_chains'] ?></td>
                            <td><span class="badge badge-status-info"><?= e($r['checkpoint_status']) ?></span></td>
                            <td>
                                <span class="badge <?= $r['overall_status'] === 'VALID' ? 'badge-status-valid' : 'badge-status-tampered' ?>">
                                    <?= e($r['overall_status']) ?>
                                </span>
                            </td>
                            <td class="d-flex gap-1">
                                <a href="<?= e(url('admin/reports.php?view=' . (int) $r['id'])) ?>" class="btn btn-sm btn-outline-info">Lihat</a>
                                <a href="<?= e(url('admin/reports.php?export=csv&id=' . (int) $r['id'])) ?>" class="btn btn-sm btn-outline-success">CSV</a>
                                <a href="<?= e(url('admin/reports.php?export=pdf&id=' . (int) $r['id'])) ?>" class="btn btn-sm btn-outline-danger">PDF</a>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                <?php endif; ?>
            </tbody>
        </table>
    </div>
</div>

<?php require dirname(__DIR__) . '/partials/layout_end.php'; ?>
