<?php
declare(strict_types=1);

/**
 * CLI Initial Administrator Bootstrap Tool
 * Usage: php database/seed_admin.php <username> <email> <full_name>
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit('CLI only');
}

require_once dirname(__DIR__) . '/config/app.php';
require_once dirname(__DIR__) . '/core/Auth.php';

$username = $argv[1] ?? '';
$email = $argv[2] ?? '';
$fullName = $argv[3] ?? 'Security Administrator';

if ($username === '' || $email === '') {
    fwrite(STDERR, "Usage: php database/seed_admin.php <username> <email> \"<full_name>\"\n");
    exit(1);
}

$auth = new Auth();
if ($auth->hasAnyAdmin()) {
    fwrite(STDERR, "An active administrator already exists.\n");
    exit(1);
}

echo "Enter strong password (min 8 chars, upper, lower, digit): ";
$password = trim((string) fgets(STDIN));

$res = $auth->createInitialAdmin([
    'username' => $username,
    'email' => $email,
    'full_name' => $fullName,
    'password' => $password,
    'confirm_password' => $password,
]);

if (!$res['success']) {
    fwrite(STDERR, "Error: " . $res['message'] . "\n");
    exit(1);
}

echo "Administrator '{$username}' created successfully (ID #{$res['user_id']}).\n";
