<?php
declare(strict_types=1);

/**
 * Shared Dashboard Layout Start
 * Expected variables: $pageTitle, $activeMenu, $currentUser
 */

require_once dirname(__DIR__) . '/core/SecurityMonitor.php';
require_once dirname(__DIR__) . '/core/IntegrityChecker.php';

$appConfig = require dirname(__DIR__) . '/config/app.php';
$pageTitle = $pageTitle ?? $appConfig['name'];
$activeMenu = $activeMenu ?? '';
$isAdmin = (($currentUser['role'] ?? '') === 'admin');

$openAlertsCount = 0;
$latestReport = null;
try {
    $monitor = new SecurityMonitor();
    $openAlertsCount = $monitor->countOpenAlerts();
    $checker = new IntegrityChecker();
    $latestReport = $checker->getLatestReport();
} catch (Throwable) {
    // Non-fatal fallback
}

$integrityBadgeClass = 'badge-status-pending';
$integrityBadgeText = 'UNCHECKED';
if ($latestReport !== null) {
    $st = (string) $latestReport['overall_status'];
    $integrityBadgeText = $st;
    $integrityBadgeClass = match ($st) {
        'VALID' => 'badge-status-valid',
        'TAMPERED', 'CHAIN_BROKEN', 'CHECKPOINT_MISMATCH' => 'badge-status-tampered',
        default => 'badge-status-pending',
    };
}
$flashes = getFlashes();
?>
<!DOCTYPE html>
<html lang="id" data-bs-theme="dark">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title><?= e($pageTitle) ?> — <?= e($appConfig['name']) ?></title>
    <link rel="icon" type="image/svg+xml" href="<?= e(url('assets/img/logo.svg')) ?>">
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
    <link href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css" rel="stylesheet">
    <link href="<?= e(url('assets/css/style.css')) ?>" rel="stylesheet">
</head>
<body>
<div id="sidebarBackdrop" class="d-none position-fixed top-0 start-0 w-100 h-100 bg-black bg-opacity-50" style="z-index: 1035;"></div>

<div class="app-wrapper">
    <aside id="appSidebar" class="sidebar">
        <div class="sidebar-brand">
            <img src="<?= e(url('assets/img/logo.svg')) ?>" alt="Logo" width="38" height="38">
            <div>
                <div class="sidebar-brand-title">SECURE ACTIVITY LOG</div>
                <div class="sidebar-brand-sub">SHA-256 Hash Chaining</div>
            </div>
        </div>

        <nav class="sidebar-nav">
            <?php if ($isAdmin): ?>
                <div class="nav-section-label">Security Operations</div>
                <a href="<?= e(url('admin/dashboard.php')) ?>" class="sidebar-link <?= $activeMenu === 'dashboard' ? 'active' : '' ?>">
                    <span class="sidebar-link-inner"><i class="bi bi-speedometer2"></i> Dashboard</span>
                </a>
                <a href="<?= e(url('admin/activities.php')) ?>" class="sidebar-link <?= $activeMenu === 'activities' ? 'active' : '' ?>">
                    <span class="sidebar-link-inner"><i class="bi bi-journal-text"></i> Activity History</span>
                </a>
                <a href="<?= e(url('admin/hash-explorer.php')) ?>" class="sidebar-link <?= $activeMenu === 'hash-explorer' ? 'active' : '' ?>">
                    <span class="sidebar-link-inner"><i class="bi bi-diagram-3"></i> Hash Chain Explorer</span>
                </a>

                <div class="nav-section-label">Cryptographic Integrity</div>
                <a href="<?= e(url('admin/integrity-check.php')) ?>" class="sidebar-link <?= $activeMenu === 'integrity' ? 'active' : '' ?>">
                    <span class="sidebar-link-inner"><i class="bi bi-shield-check"></i> Integrity Check</span>
                </a>
                <a href="<?= e(url('admin/checkpoints.php')) ?>" class="sidebar-link <?= $activeMenu === 'checkpoints' ? 'active' : '' ?>">
                    <span class="sidebar-link-inner"><i class="bi bi-key"></i> Checkpoints (HMAC)</span>
                </a>
                <a href="<?= e(url('admin/alerts.php')) ?>" class="sidebar-link <?= $activeMenu === 'alerts' ? 'active' : '' ?>">
                    <span class="sidebar-link-inner"><i class="bi bi-exclamation-triangle"></i> Security Alerts</span>
                    <?php if ($openAlertsCount > 0): ?>
                        <span class="badge rounded-pill bg-danger"><?= (int) $openAlertsCount ?></span>
                    <?php endif; ?>
                </a>
                <a href="<?= e(url('admin/reports.php')) ?>" class="sidebar-link <?= $activeMenu === 'reports' ? 'active' : '' ?>">
                    <span class="sidebar-link-inner"><i class="bi bi-file-earmark-bar-graph"></i> Audit Reports</span>
                </a>

                <div class="nav-section-label">Administration</div>
                <a href="<?= e(url('admin/users.php')) ?>" class="sidebar-link <?= $activeMenu === 'users' ? 'active' : '' ?>">
                    <span class="sidebar-link-inner"><i class="bi bi-people"></i> User Management</span>
                </a>
            <?php else: ?>
                <div class="nav-section-label">Workspace</div>
                <a href="<?= e(url('user/dashboard.php')) ?>" class="sidebar-link <?= $activeMenu === 'dashboard' ? 'active' : '' ?>">
                    <span class="sidebar-link-inner"><i class="bi bi-speedometer2"></i> My Dashboard</span>
                </a>
                <a href="<?= e(url('user/activities.php')) ?>" class="sidebar-link <?= $activeMenu === 'activities' ? 'active' : '' ?>">
                    <span class="sidebar-link-inner"><i class="bi bi-clock-history"></i> My Activities</span>
                </a>
            <?php endif; ?>

            <div class="nav-section-label">Account</div>
            <a href="<?= e(url('auth/change-password.php')) ?>" class="sidebar-link <?= $activeMenu === 'password' ? 'active' : '' ?>">
                <span class="sidebar-link-inner"><i class="bi bi-lock"></i> Change Password</span>
            </a>
            <a href="<?= e(url('auth/logout.php')) ?>" class="sidebar-link text-danger">
                <span class="sidebar-link-inner"><i class="bi bi-box-arrow-right"></i> Logout</span>
            </a>
        </nav>

        <div class="sidebar-footer">
            <div class="d-flex align-items-center justify-content-between">
                <div class="text-truncate">
                    <div class="fw-semibold small text-white text-truncate"><?= e($currentUser['full_name']) ?></div>
                    <div class="text-muted" style="font-size: 0.74rem;">@<?= e($currentUser['username']) ?></div>
                </div>
                <span class="badge <?= $isAdmin ? 'bg-primary' : 'bg-secondary' ?> text-uppercase" style="font-size: 0.68rem;">
                    <?= $isAdmin ? 'Admin' : 'User' ?>
                </span>
            </div>
        </div>
    </aside>

    <div class="main-content">
        <header class="topbar">
            <div class="d-flex align-items-center gap-3">
                <button id="sidebarToggle" type="button" class="btn btn-sm btn-outline-secondary d-lg-none" aria-label="Toggle Menu">
                    <i class="bi bi-list fs-5"></i>
                </button>
                <div>
                    <h1 class="h5 mb-0 fw-semibold text-white"><?= e($pageTitle) ?></h1>
                    <div class="text-muted d-none d-sm-block" style="font-size: 0.75rem;"><?= e($appConfig['tagline']) ?></div>
                </div>
            </div>

            <div class="d-flex align-items-center gap-2 flex-wrap">
                <?php if ($isAdmin): ?>
                    <a href="<?= e(url('admin/integrity-check.php')) ?>" class="badge rounded-pill px-3 py-2 text-decoration-none <?= $integrityBadgeClass ?>">
                        <i class="bi bi-shield-lock me-1"></i>
                        Chain: <?= e($integrityBadgeText) ?>
                    </a>
                    <form method="post" action="<?= e(url('admin/integrity-check.php')) ?>" class="d-inline">
                        <?= csrfField() ?>
                        <input type="hidden" name="action" value="run_check">
                        <button type="submit" class="btn btn-sm btn-primary">
                            <i class="bi bi-play-fill"></i> Run Integrity Check
                        </button>
                    </form>
                <?php endif; ?>
            </div>
        </header>

        <main class="page-body">
            <?php foreach ($flashes as $flash): ?>
                <?php
                    $alertClass = match ($flash['type']) {
                        'success' => 'alert-success',
                        'danger', 'error' => 'alert-danger',
                        'warning' => 'alert-warning',
                        default => 'alert-info',
                    };
                ?>
                <div class="alert <?= $alertClass ?> alert-dismissible fade show border-0 shadow-sm" role="alert">
                    <?= e($flash['message']) ?>
                    <button type="button" class="btn-close" data-bs-dismiss="alert" aria-label="Close"></button>
                </div>
            <?php endforeach; ?>
