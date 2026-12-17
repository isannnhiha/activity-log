<?php
declare(strict_types=1);

/**
 * Authentication Middleware
 * Ensures an active authenticated session exists before rendering protected pages.
 */

require_once dirname(__DIR__) . '/config/app.php';
require_once dirname(__DIR__) . '/core/helpers.php';
require_once dirname(__DIR__) . '/core/Auth.php';

setSecurityHeaders();
initSecureSession();

$auth = new Auth();
$currentUser = $auth->currentUser();

if ($currentUser === null) {
    if (!$auth->hasAnyAdmin()) {
        redirect('auth/setup.php');
    }
    setFlash('warning', 'Silakan login terlebih dahulu untuk mengakses halaman ini.');
    redirect('auth/login.php');
}
