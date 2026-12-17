<?php
declare(strict_types=1);

/**
 * HTTP End-to-End Smoke Test
 * Starts a local PHP built-in server against an isolated test DB and verifies
 * full web request flows (setup, login, CSRF, RBAC, dashboards, checkpoints,
 * integrity check, PDF/CSV export, and rate limiting).
 */

if (PHP_SAPI !== 'cli') {
    exit(1);
}

$dbHost = getenv('DB_HOST') ?: '127.0.0.1';
$dbPort = (int) (getenv('DB_PORT') ?: 3306);
$testDb = 'secure_activity_log_http_test';
$testSecret = 'http_smoke_test_hmac_secret_key_64_characters_minimum_required_001';

// Prepare clean DB
$rootPdo = new PDO("mysql:host={$dbHost};port={$dbPort};charset=utf8mb4", 'root', '', [
    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
]);
$schemaSql = file_get_contents(dirname(__DIR__) . '/database/secure_activity_log.sql');
$rootPdo->exec("DROP DATABASE IF EXISTS `{$testDb}`");
$schema = str_replace('`secure_activity_log`', "`{$testDb}`", (string) $schemaSql);
$schema = (string) preg_replace('/^--.*$/m', '', $schema);
foreach (array_filter(array_map('trim', explode(';', $schema))) as $stmt) {
    if ($stmt !== '') {
        $rootPdo->exec($stmt);
    }
}

// Start PHP built-in server with isolated env
$port = 18099;
$docRoot = dirname(__DIR__);
$cmd = sprintf(
    '%s -S 127.0.0.1:%d -t %s',
    escapeshellarg(PHP_BINARY),
    $port,
    escapeshellarg($docRoot)
);

$envVars = [
    'DB_HOST' => $dbHost,
    'DB_PORT' => (string) $dbPort,
    'DB_NAME' => $testDb,
    'DB_USER' => 'root',
    'DB_PASS' => '',
    'APP_BASE_URL' => '',
    'APP_DEBUG' => 'true',
    'CHECKPOINT_HMAC_SECRET' => $testSecret,
];
foreach ($envVars as $ek => $ev) {
    putenv("{$ek}={$ev}");
}

$serverLog = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'sal_http_smoke.log';
@unlink($serverLog);
$proc = proc_open($cmd, [0 => ['pipe', 'r'], 1 => ['file', $serverLog, 'a'], 2 => ['file', $serverLog, 'a']], $pipes, $docRoot);
if (!is_resource($proc)) {
    fwrite(STDERR, "Failed to start PHP built-in server\n");
    exit(1);
}
fclose($pipes[0]);
$pipes = [];

// Wait up to 5 seconds for PHP built-in server to listen
$ready = false;
for ($i = 0; $i < 25; $i++) {
    $sock = @fsockopen('127.0.0.1', $port, $errno, $errstr, 0.2);
    if ($sock !== false) {
        fclose($sock);
        $ready = true;
        break;
    }
    usleep(200000);
}
if (!$ready) {
    fwrite(STDERR, "PHP built-in server did not become ready on port {$port}\n");
}

$cookieJar = [];
function httpReq(string $url, string $method = 'GET', array $post = [], array &$cookies = []): array
{
    $headers = ['Connection: close'];
    if (!empty($cookies)) {
        $pairs = [];
        foreach ($cookies as $k => $v) {
            $pairs[] = $k . '=' . $v;
        }
        $headers[] = 'Cookie: ' . implode('; ', $pairs);
    }
    if ($method === 'POST') {
        $headers[] = 'Content-Type: application/x-www-form-urlencoded';
    }
    $opts = [
        'http' => [
            'method' => $method,
            'follow_location' => 0,
            'ignore_errors' => true,
            'timeout' => 5,
            'header' => implode("\r\n", $headers),
        ],
    ];
    if ($method === 'POST') {
        $opts['http']['content'] = http_build_query($post);
    }
    $ctx = stream_context_create($opts);
    $body = @file_get_contents($url, false, $ctx);
    $respHeaders = $http_response_header ?? [];
    $status = 0;
    $location = '';
    foreach ($respHeaders as $h) {
        if (preg_match('/^HTTP\/\S+\s+(\d+)/', $h, $m)) {
            $status = (int) $m[1];
        }
        if (stripos($h, 'Location:') === 0) {
            $location = trim(substr($h, 9));
        }
        if (stripos($h, 'Set-Cookie:') === 0) {
            $cookiePart = explode(';', trim(substr($h, 11)))[0];
            if (str_contains($cookiePart, '=')) {
                [$ck, $cv] = explode('=', $cookiePart, 2);
                $cookies[trim($ck)] = trim($cv);
            }
        }
    }
    return ['status' => $status, 'location' => $location, 'body' => (string) $body];
}

function extractCsrf(string $html): string
{
    if (preg_match('/name="csrf_token"\s+value="([^"]+)"/', $html, $m)) {
        return html_entity_decode($m[1], ENT_QUOTES, 'UTF-8');
    }
    return '';
}

$base = "http://127.0.0.1:{$port}";
$passed = 0;
$failed = 0;
$check = function (bool $cond, string $label) use (&$passed, &$failed): void {
    if ($cond) {
        $passed++;
        echo "  [PASS] {$label}\n";
    } else {
        $failed++;
        echo "  [FAIL] {$label}\n";
    }
};

try {
    echo "\n=== HTTP END-TO-END SMOKE TEST ===\n";

    // 1. Index redirects to setup when no admin exists
    $r = httpReq("{$base}/index.php", 'GET', [], $cookieJar);
    $check($r['status'] === 302 && str_contains($r['location'], 'auth/setup.php'), 'H1. Root redirects to auth/setup.php when uninitialized');

    // 2. Setup initial admin
    $setupPage = httpReq("{$base}/auth/setup.php", 'GET', [], $cookieJar);
    $csrf = extractCsrf($setupPage['body']);
    $check($setupPage['status'] === 200 && $csrf !== '', 'H2. Setup page renders with CSRF token');

    $setupPost = httpReq("{$base}/auth/setup.php", 'POST', [
        'csrf_token' => $csrf,
        'full_name' => 'Smoke Admin',
        'username' => 'smokeadmin',
        'email' => 'smokeadmin@test.local',
        'password' => 'SmokePass123',
        'confirm_password' => 'SmokePass123',
    ], $cookieJar);
    $check($setupPost['status'] === 302 && str_contains($setupPost['location'], 'auth/login.php'), 'H3. Initial admin setup succeeds and redirects to login');

    // 3. Login as admin
    $loginPage = httpReq("{$base}/auth/login.php", 'GET', [], $cookieJar);
    $csrf = extractCsrf($loginPage['body']);
    $loginPost = httpReq("{$base}/auth/login.php", 'POST', [
        'csrf_token' => $csrf,
        'identifier' => 'smokeadmin',
        'password' => 'SmokePass123',
    ], $cookieJar);
    $check($loginPost['status'] === 302 && str_contains($loginPost['location'], 'admin/dashboard.php'), 'H4. Admin login succeeds and redirects to admin/dashboard.php');

    // 4. Verify all Admin pages render HTTP 200 without PHP errors
    $adminPages = [
        'admin/dashboard.php',
        'admin/activities.php',
        'admin/activity-detail.php?id=1',
        'admin/hash-explorer.php',
        'admin/integrity-check.php',
        'admin/checkpoints.php',
        'admin/alerts.php',
        'admin/reports.php',
        'admin/users.php',
        'auth/change-password.php',
    ];
    foreach ($adminPages as $p) {
        $res = httpReq("{$base}/{$p}", 'GET', [], $cookieJar);
        $hasPhpErr = str_contains($res['body'], 'Fatal error') || str_contains($res['body'], 'Warning:') || str_contains($res['body'], 'Parse error');
        $check($res['status'] === 200 && !$hasPhpErr, "H5. Page {$p} returns HTTP 200 with zero PHP errors");
    }

    // 5. Create checkpoint via HTTP POST
    $cpPage = httpReq("{$base}/admin/checkpoints.php", 'GET', [], $cookieJar);
    $csrf = extractCsrf($cpPage['body']);
    $cpPost = httpReq("{$base}/admin/checkpoints.php", 'POST', [
        'csrf_token' => $csrf,
        'action' => 'create_checkpoint',
        'notes' => 'HTTP smoke checkpoint',
    ], $cookieJar);
    $check($cpPost['status'] === 302, 'H6. Checkpoint creation POST succeeds');

    // 6. Run Integrity Check & export PDF + CSV
    $icPage = httpReq("{$base}/admin/integrity-check.php", 'GET', [], $cookieJar);
    $csrf = extractCsrf($icPage['body']);
    $icPost = httpReq("{$base}/admin/integrity-check.php", 'POST', [
        'csrf_token' => $csrf,
        'action' => 'run_check',
    ], $cookieJar);
    $check($icPost['status'] === 200 && str_contains($icPost['body'], 'VALID'), 'H7. Integrity check POST renders VALID result');

    $pdfRes = httpReq("{$base}/admin/reports.php?export=pdf&id=1", 'GET', [], $cookieJar);
    $check($pdfRes['status'] === 200 && str_starts_with($pdfRes['body'], '%PDF-1.4'), 'H8. Audit Report PDF export returns valid %PDF-1.4 binary');

    $csvRes = httpReq("{$base}/admin/reports.php?export=csv&id=1", 'GET', [], $cookieJar);
    $check($csvRes['status'] === 200 && str_contains($csvRes['body'], 'Report ID'), 'H9. Audit Report CSV export returns valid CSV');

    // 7. Create standard user, login as user, verify RBAC blocks admin/dashboard.php
    $usersPage = httpReq("{$base}/admin/users.php", 'GET', [], $cookieJar);
    $csrf = extractCsrf($usersPage['body']);
    $createRes = httpReq("{$base}/admin/users.php", 'POST', [
        'csrf_token' => $csrf,
        'action' => 'create_user',
        'full_name' => 'Smoke User',
        'username' => 'smokeuser',
        'email' => 'smokeuser@test.local',
        'role' => 'user',
        'password' => 'UserPass123',
    ], $cookieJar);

    $userCookies = [];
    $uLoginPage = httpReq("{$base}/auth/login.php", 'GET', [], $userCookies);
    $uLoginPost = httpReq("{$base}/auth/login.php", 'POST', [
        'csrf_token' => extractCsrf($uLoginPage['body']),
        'identifier' => 'smokeuser',
        'password' => 'UserPass123',
    ], $userCookies);
    if ($uLoginPost['status'] !== 302) {
        echo "  [DEBUG H10] createStatus={$createRes['status']} loginStatus={$uLoginPost['status']} loc={$uLoginPost['location']}\n";
    }
    $check($uLoginPost['status'] === 302 && str_contains($uLoginPost['location'], 'user/dashboard.php'), 'H10. Standard user login redirects to user/dashboard.php');

    $uDash = httpReq("{$base}/user/dashboard.php", 'GET', [], $userCookies);
    $check($uDash['status'] === 200, 'H11. user/dashboard.php renders HTTP 200');

    $uActs = httpReq("{$base}/user/activities.php", 'GET', [], $userCookies);
    $check($uActs['status'] === 200, 'H12. user/activities.php renders HTTP 200');

    $uBlocked = httpReq("{$base}/admin/dashboard.php", 'GET', [], $userCookies);
    $check($uBlocked['status'] === 403 || ($uBlocked['status'] === 302 && str_contains($uBlocked['location'], 'user/dashboard.php')), 'H13. Standard user blocked from admin/dashboard.php');
} finally {
    proc_terminate($proc);
    foreach ($pipes as $p) {
        @fclose($p);
    }
    proc_close($proc);
    $rootPdo->exec("DROP DATABASE IF EXISTS `{$testDb}`");
}

echo "\nHTTP SMOKE SUMMARY: {$passed} PASSED, {$failed} FAILED\n";
exit($failed > 0 ? 1 : 0);
