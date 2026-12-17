<?php
declare(strict_types=1);

/**
 * Administrator Role-Based Access Control Middleware
 * Protects admin-only endpoints and logs unauthorized access attempts.
 */

require_once __DIR__ . '/auth.php';
require_once dirname(__DIR__) . '/core/SecurityMonitor.php';
require_once dirname(__DIR__) . '/core/ActivityLogger.php';

if (($currentUser['role'] ?? '') !== 'admin') {
    $requestedUri = (string) ($_SERVER['REQUEST_URI'] ?? 'unknown');
    $log = logActivity(
        ActivityLogger::TYPE_UNAUTHORIZED_ACCESS,
        sprintf('User "%s" attempted unauthorized access to admin endpoint: %s', $currentUser['username'], $requestedUri),
        (int) $currentUser['id'],
        null,
        false
    );

    $monitor = new SecurityMonitor();
    $monitor->createAlert(
        'UNAUTHORIZED_ADMIN_ACCESS',
        sprintf('User "%s" (ID #%d) attempted to access admin resource %s from IP %s', $currentUser['username'], $currentUser['id'], $requestedUri, getClientIp()),
        SecurityMonitor::SEVERITY_HIGH,
        (int) $log['id']
    );

    http_response_code(403);
    setFlash('danger', 'Akses ditolak. Halaman ini hanya tersedia untuk Administrator.');
    redirect('user/dashboard.php');
}
