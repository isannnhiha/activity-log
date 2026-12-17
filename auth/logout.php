<?php
declare(strict_types=1);

require_once dirname(__DIR__) . '/config/app.php';
require_once dirname(__DIR__) . '/core/helpers.php';
require_once dirname(__DIR__) . '/core/Auth.php';

setSecurityHeaders();
initSecureSession();

$auth = new Auth();
$auth->logout();

initSecureSession();
setFlash('success', 'Anda telah keluar dari sistem.');
redirect('auth/login.php');
