<?php
declare(strict_types=1);

/**
 * SECURE ACTIVITY LOG - Automated Test Suite
 *
 * Covers:
 * A. Functional Testing (Register, Login, Logout, Activity Recording, Hash Generation)
 * B. Hash Testing (SHA-256 digest, GENESIS, Chaining, Avalanche effect)
 * C. Integrity Testing (Normal, Mutated description, Mutated user_id, Deleted log,
 *    Inserted log, Mutated current_hash, Mutated previous_hash, Swapped log order)
 * D. Checkpoint Testing (Valid, Wrong secret key, Modified checkpoint, Chain mismatch)
 * E. Concurrency Testing (Parallel PHP processes appending logs simultaneously)
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit('CLI only');
}

$testDbName = 'secure_activity_log_test';
$testSecret = 'test_hmac_secret_key_for_automated_verification_suite_64bytes_012345';

putenv('DB_NAME=' . $testDbName);
putenv('CHECKPOINT_HMAC_SECRET=' . $testSecret);
$_ENV['DB_NAME'] = $testDbName;
$_ENV['CHECKPOINT_HMAC_SECRET'] = $testSecret;
$_SERVER['DB_NAME'] = $testDbName;
$_SERVER['CHECKPOINT_HMAC_SECRET'] = $testSecret;

require_once dirname(__DIR__) . '/config/app.php';
require_once dirname(__DIR__) . '/core/Database.php';
require_once dirname(__DIR__) . '/core/HashEngine.php';
require_once dirname(__DIR__) . '/core/HashChain.php';
require_once dirname(__DIR__) . '/core/ActivityLogger.php';
require_once dirname(__DIR__) . '/core/Auth.php';
require_once dirname(__DIR__) . '/core/CheckpointManager.php';
require_once dirname(__DIR__) . '/core/IntegrityChecker.php';

class TestRunner
{
    public int $passed = 0;
    public int $failed = 0;
    /** @var array<int, string> */
    public array $results = [];

    public function assertTrue(bool $condition, string $name, string $detail = ''): void
    {
        if ($condition) {
            $this->passed++;
            $this->results[] = "[PASS] {$name}";
            echo "  [PASS] {$name}\n";
        } else {
            $this->failed++;
            $msg = "[FAIL] {$name}" . ($detail !== '' ? " -> {$detail}" : '');
            $this->results[] = $msg;
            echo "  {$msg}\n";
        }
    }

    public function assertEquals(mixed $expected, mixed $actual, string $name): void
    {
        $ok = ($expected === $actual);
        $detail = $ok ? '' : ('expected ' . var_export($expected, true) . ', got ' . var_export($actual, true));
        $this->assertTrue($ok, $name, $detail);
    }
}

$t = new TestRunner();

// Setup isolated test database from schema
$dbConfig = require dirname(__DIR__) . '/config/database.php';
$rootPdo = new PDO(
    sprintf('mysql:host=%s;port=%d;charset=%s', $dbConfig['host'], $dbConfig['port'], $dbConfig['charset']),
    $dbConfig['username'],
    $dbConfig['password'],
    $dbConfig['options']
);

$schemaSql = file_get_contents(dirname(__DIR__) . '/database/secure_activity_log.sql');
if ($schemaSql === false) {
    fwrite(STDERR, "Unable to read database/secure_activity_log.sql\n");
    exit(1);
}

$rootPdo->exec("DROP DATABASE IF EXISTS `{$testDbName}`");
$schemaForTest = str_replace('`secure_activity_log`', "`{$testDbName}`", $schemaSql);
$schemaNoComments = (string) preg_replace('/^--.*$/m', '', $schemaForTest);
foreach (array_filter(array_map('trim', explode(';', $schemaNoComments))) as $stmt) {
    if ($stmt !== '') {
        $rootPdo->exec($stmt);
    }
}

Database::reset();
$pdo = Database::getConnection();

function resetLogsTable(PDO $pdo): void
{
    $pdo->exec('DELETE FROM security_alerts');
    $pdo->exec('DELETE FROM verification_reports');
    $pdo->exec('DELETE FROM integrity_checkpoints');
    $pdo->exec('DELETE FROM activity_logs');
    $pdo->exec('ALTER TABLE activity_logs AUTO_INCREMENT = 1');
    $pdo->exec(
        "UPDATE hash_chain_state
         SET last_log_id = 0, last_chain_seq = 0, last_hash = '" . HashEngine::getGenesisHash() . "'
         WHERE id = 1"
    );
}

echo "\n=== A. FUNCTIONAL TESTING ===\n";
$auth = new Auth($pdo);
$adminReg = $auth->createInitialAdmin([
    'username' => 'admin_test',
    'email' => 'admin@test.local',
    'full_name' => 'Admin Tester',
    'password' => 'StrongPass123',
    'confirm_password' => 'StrongPass123',
]);
$t->assertTrue($adminReg['success'], 'A1. Initial administrator registration succeeds');

$userReg = $auth->register([
    'username' => 'alice_test',
    'email' => 'alice@test.local',
    'full_name' => 'Alice Tester',
    'password' => 'AlicePass123',
    'confirm_password' => 'AlicePass123',
], 'user', (int) $adminReg['user_id']);
$t->assertTrue($userReg['success'], 'A2. Standard user registration succeeds');
$aliceId = (int) $userReg['user_id'];

$badLogin = $auth->login('alice_test', 'WrongPass999', '127.0.0.1', 'TestSuite/1.0');
$t->assertTrue(!$badLogin['success'], 'A3. Invalid password login is rejected and logged');

$goodLogin = $auth->login('alice_test', 'AlicePass123', '127.0.0.1', 'TestSuite/1.0');
$t->assertTrue($goodLogin['success'], 'A4. Valid user login succeeds');

$logger = new ActivityLogger($pdo);
$recorded = $logger->log(ActivityLogger::TYPE_VIEW_ACTIVITY, 'Viewed test record', $aliceId, '127.0.0.1', 'TestSuite/1.0', null, false);
$t->assertTrue(HashEngine::isValidSha256Format((string) $recorded['current_hash']), 'A5. Activity recording generates valid 64-char SHA-256 hash');

$_SESSION['user_id'] = $aliceId;
$_SESSION['username'] = 'alice_test';
$auth->logout();
$logoutCount = (int) $pdo->query("SELECT COUNT(*) FROM activity_logs WHERE activity_type = 'LOGOUT'")->fetchColumn();
$t->assertTrue($logoutCount >= 1, 'A6. Logout records LOGOUT event');

echo "\n=== B. HASH TESTING ===\n";
resetLogsTable($pdo);

$sampleData = [
    'id' => 1,
    'chain_seq' => 1,
    'user_id' => $aliceId,
    'activity_type' => 'ACCESS_DASHBOARD',
    'description' => 'Hash unit test',
    'ip_address' => '127.0.0.1',
    'user_agent' => 'TestAgent',
    'created_at' => '2026-12-11 10:00:00',
    'previous_hash' => HashEngine::getGenesisHash(),
];
$expectedDigest = hash(
    'sha256',
    json_encode($sampleData, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR) . HashEngine::getGenesisHash()
);
$t->assertEquals($expectedDigest, HashEngine::generateHash($sampleData, HashEngine::getGenesisHash()), 'B1. HashEngine produces exact expected SHA-256 digest');

$log1 = $logger->log(ActivityLogger::TYPE_ACCESS_DASHBOARD, 'First genesis log', $aliceId, '127.0.0.1', 'Agent/1', '2026-12-11 10:01:00', false);
$t->assertEquals(HashEngine::getGenesisHash(), $log1['previous_hash'], 'B2. First log uses GENESIS_HASH as previous_hash');

$log2 = $logger->log(ActivityLogger::TYPE_VIEW_ACTIVITY, 'Second chained log', $aliceId, '127.0.0.1', 'Agent/1', '2026-12-11 10:02:00', false);
$t->assertEquals($log1['current_hash'], $log2['previous_hash'], 'B3. Second log uses log1 current_hash as previous_hash');

$mutatedData = $sampleData;
$mutatedData['description'] = 'Hash unit test MODIFIED';
$t->assertTrue(
    !hash_equals(HashEngine::generateHash($sampleData, HashEngine::getGenesisHash()), HashEngine::generateHash($mutatedData, HashEngine::getGenesisHash())),
    'B4. Hash changes completely when payload data changes'
);

echo "\n=== C. INTEGRITY TESTING (TAMPER DETECTION) ===\n";
$checker = new IntegrityChecker($pdo);

// Seed 4 clean chained logs
resetLogsTable($pdo);
$l1 = $logger->log(ActivityLogger::TYPE_LOGIN_SUCCESS, 'Log one', $aliceId, '127.0.0.1', 'UA', '2026-12-11 11:00:00', false);
$l2 = $logger->log(ActivityLogger::TYPE_ACCESS_DASHBOARD, 'Log two', $aliceId, '127.0.0.1', 'UA', '2026-12-11 11:01:00', false);
$l3 = $logger->log(ActivityLogger::TYPE_VIEW_ACTIVITY, 'Log three', $aliceId, '127.0.0.1', 'UA', '2026-12-11 11:02:00', false);
$l4 = $logger->log(ActivityLogger::TYPE_EXPORT_REPORT, 'Log four', $aliceId, '127.0.0.1', 'UA', '2026-12-11 11:03:00', false);

$resNormal = $checker->runVerification((int) $adminReg['user_id'], false, false);
$t->assertEquals(IntegrityChecker::STATUS_VALID, $resNormal['overall_status'], 'C1. Clean chain verifies as VALID');

// C2: Description modified
$pdo->exec("UPDATE activity_logs SET description = 'Tampered desc' WHERE id = 2");
$resDesc = $checker->runVerification(null, false, false);
$t->assertEquals(IntegrityChecker::STATUS_TAMPERED, $resDesc['overall_status'], 'C2. Modified description detected as TAMPERED');
$pdo->exec("UPDATE activity_logs SET description = 'Log two' WHERE id = 2");

// C3: User ID modified
$adminId = (int) $adminReg['user_id'];
$pdo->exec("UPDATE activity_logs SET user_id = {$adminId} WHERE id = 2");
$resUid = $checker->runVerification(null, false, false);
$t->assertEquals(IntegrityChecker::STATUS_TAMPERED, $resUid['overall_status'], 'C3. Modified user_id detected as TAMPERED');
$pdo->exec("UPDATE activity_logs SET user_id = {$aliceId} WHERE id = 2");

// C4: Log deleted (middle log #2 deleted)
$pdo->exec('DELETE FROM activity_logs WHERE id = 2');
$resDel = $checker->runVerification(null, false, false);
$t->assertEquals(IntegrityChecker::STATUS_CHAIN_BROKEN, $resDel['overall_status'], 'C4. Deleted middle log detected as CHAIN_BROKEN');

// Restore clean 4 logs for remaining C tests
resetLogsTable($pdo);
$l1 = $logger->log(ActivityLogger::TYPE_LOGIN_SUCCESS, 'Log one', $aliceId, '127.0.0.1', 'UA', '2026-12-11 11:00:00', false);
$l2 = $logger->log(ActivityLogger::TYPE_ACCESS_DASHBOARD, 'Log two', $aliceId, '127.0.0.1', 'UA', '2026-12-11 11:01:00', false);
$l3 = $logger->log(ActivityLogger::TYPE_VIEW_ACTIVITY, 'Log three', $aliceId, '127.0.0.1', 'UA', '2026-12-11 11:02:00', false);
$l4 = $logger->log(ActivityLogger::TYPE_EXPORT_REPORT, 'Log four', $aliceId, '127.0.0.1', 'UA', '2026-12-11 11:03:00', false);

// C5: Forged log inserted in middle/end
$forgedPrev = str_repeat('a', 64);
$forgedCurr = str_repeat('b', 64);
$pdo->exec("INSERT INTO activity_logs (id, chain_seq, user_id, activity_type, description, ip_address, user_agent, created_at, previous_hash, current_hash)
            VALUES (99, 5, {$aliceId}, 'LOGIN_SUCCESS', 'Injected row', '10.0.0.9', 'EvilBot', '2026-12-11 11:04:00', '{$forgedPrev}', '{$forgedCurr}')");
$resIns = $checker->runVerification(null, false, false);
$t->assertEquals(IntegrityChecker::STATUS_CHAIN_BROKEN, $resIns['overall_status'], 'C5. Inserted forged log detected as CHAIN_BROKEN');
$pdo->exec('DELETE FROM activity_logs WHERE id = 99');

// C6: current_hash modified
$pdo->exec("UPDATE activity_logs SET current_hash = '" . str_repeat('f', 64) . "' WHERE id = 3");
$resHashMod = $checker->runVerification(null, false, false);
$t->assertTrue(in_array($resHashMod['overall_status'], [IntegrityChecker::STATUS_TAMPERED, IntegrityChecker::STATUS_CHAIN_BROKEN], true), 'C6. Modified current_hash detected');

// Restore clean 4 logs
resetLogsTable($pdo);
$l1 = $logger->log(ActivityLogger::TYPE_LOGIN_SUCCESS, 'Log one', $aliceId, '127.0.0.1', 'UA', '2026-12-11 11:00:00', false);
$l2 = $logger->log(ActivityLogger::TYPE_ACCESS_DASHBOARD, 'Log two', $aliceId, '127.0.0.1', 'UA', '2026-12-11 11:01:00', false);
$l3 = $logger->log(ActivityLogger::TYPE_VIEW_ACTIVITY, 'Log three', $aliceId, '127.0.0.1', 'UA', '2026-12-11 11:02:00', false);
$l4 = $logger->log(ActivityLogger::TYPE_EXPORT_REPORT, 'Log four', $aliceId, '127.0.0.1', 'UA', '2026-12-11 11:03:00', false);

// C7: previous_hash modified
$pdo->exec("UPDATE activity_logs SET previous_hash = '" . str_repeat('c', 64) . "' WHERE id = 3");
$resPrevMod = $checker->runVerification(null, false, false);
$t->assertEquals(IntegrityChecker::STATUS_CHAIN_BROKEN, $resPrevMod['overall_status'], 'C7. Modified previous_hash detected as CHAIN_BROKEN');

// C8: Log order swapped (chain_seq 2 <-> 3)
resetLogsTable($pdo);
$l1 = $logger->log(ActivityLogger::TYPE_LOGIN_SUCCESS, 'Log one', $aliceId, '127.0.0.1', 'UA', '2026-12-11 11:00:00', false);
$l2 = $logger->log(ActivityLogger::TYPE_ACCESS_DASHBOARD, 'Log two', $aliceId, '127.0.0.1', 'UA', '2026-12-11 11:01:00', false);
$l3 = $logger->log(ActivityLogger::TYPE_VIEW_ACTIVITY, 'Log three', $aliceId, '127.0.0.1', 'UA', '2026-12-11 11:02:00', false);
$pdo->exec('UPDATE activity_logs SET chain_seq = 99 WHERE id = 2');
$pdo->exec('UPDATE activity_logs SET chain_seq = 2 WHERE id = 3');
$pdo->exec('UPDATE activity_logs SET chain_seq = 3 WHERE id = 2');
$resSwap = $checker->runVerification(null, false, false);
$t->assertEquals(IntegrityChecker::STATUS_CHAIN_BROKEN, $resSwap['overall_status'], 'C8. Reordered log sequence detected as CHAIN_BROKEN');

echo "\n=== D. CHECKPOINT TESTING (HMAC-SHA-256) ===\n";
resetLogsTable($pdo);
$l1 = $logger->log(ActivityLogger::TYPE_LOGIN_SUCCESS, 'CP Log 1', $aliceId, '127.0.0.1', 'UA', '2026-12-11 12:00:00', false);
$l2 = $logger->log(ActivityLogger::TYPE_ACCESS_DASHBOARD, 'CP Log 2', $aliceId, '127.0.0.1', 'UA', '2026-12-11 12:01:00', false);

$cpManager = new CheckpointManager($pdo);
$cpRes = $cpManager->createCheckpoint($adminId, 'Test checkpoint', false);
$t->assertTrue($cpRes['success'], 'D1a. Checkpoint created with HMAC-SHA-256');

$cpValid = $cpManager->verifyCheckpoint($cpRes['checkpoint']);
$t->assertEquals('VALID', $cpValid['status'], 'D1b. Valid checkpoint verifies as VALID');

$cpWrongSecret = $cpManager->verifyCheckpoint($cpRes['checkpoint'], 'wrong_secret_key_that_does_not_match_at_all_123456');
$t->assertEquals('MISMATCH', $cpWrongSecret['status'], 'D2. Checkpoint fails verification when secret key is wrong');

$tamperedCp = $cpRes['checkpoint'];
$tamperedCp['total_logs'] = 999;
$cpModified = $cpManager->verifyCheckpoint($tamperedCp);
$t->assertEquals('MISMATCH', $cpModified['status'], 'D3. Modified checkpoint record detected as MISMATCH');

// D4: Attacker rewrites entire chain with valid internal SHA-256 links, leaving old valid checkpoint
$pdo->exec('DELETE FROM activity_logs');
$pdo->exec('ALTER TABLE activity_logs AUTO_INCREMENT = 1');
$pdo->exec("UPDATE hash_chain_state SET last_log_id = 0, last_chain_seq = 0, last_hash = '" . HashEngine::getGenesisHash() . "' WHERE id = 1");
$logger->log(ActivityLogger::TYPE_LOGIN_SUCCESS, 'Rewritten Log 1', $aliceId, '127.0.0.1', 'UA', '2026-12-11 12:00:00', false);
$logger->log(ActivityLogger::TYPE_ACCESS_DASHBOARD, 'Rewritten Log 2', $aliceId, '127.0.0.1', 'UA', '2026-12-11 12:01:00', false);

$resFullRewrite = $checker->runVerification(null, false, false);
$t->assertEquals(IntegrityChecker::STATUS_CHECKPOINT_MISMATCH, $resFullRewrite['overall_status'], 'D4. Full chain rewrite detected by trusted checkpoint as CHECKPOINT_MISMATCH');

echo "\n=== E. CONCURRENCY TESTING ===\n";
resetLogsTable($pdo);

$workerScript = __DIR__ . '/concurrency_worker.php';
$phpBin = PHP_BINARY;
$workers = [];
$workerCount = 4;
$iterationsPerWorker = 8;

for ($w = 1; $w <= $workerCount; $w++) {
    $cmd = escapeshellarg($phpBin) . ' ' . escapeshellarg($workerScript) . ' ' . escapeshellarg($testDbName) . ' ' . escapeshellarg("W{$w}") . ' ' . $iterationsPerWorker;
    $descriptors = [
        0 => ['pipe', 'r'],
        1 => ['pipe', 'w'],
        2 => ['pipe', 'w'],
    ];
    $proc = proc_open($cmd, $descriptors, $pipes);
    if (is_resource($proc)) {
        fclose($pipes[0]);
        $workers[] = ['proc' => $proc, 'stdout' => $pipes[1], 'stderr' => $pipes[2]];
    }
}

$workerOutputs = [];
foreach ($workers as $w) {
    $out = stream_get_contents($w['stdout']);
    $err = stream_get_contents($w['stderr']);
    fclose($w['stdout']);
    fclose($w['stderr']);
    $code = proc_close($w['proc']);
    $workerOutputs[] = ['code' => $code, 'out' => trim((string) $out), 'err' => trim((string) $err)];
}

$allOk = count($workerOutputs) === $workerCount;
foreach ($workerOutputs as $wo) {
    if ($wo['code'] !== 0) {
        $allOk = false;
    }
}
$t->assertTrue($allOk, 'E1. Parallel worker processes completed without database lock errors');

$expectedTotal = $workerCount * $iterationsPerWorker;
$actualTotal = (int) $pdo->query('SELECT COUNT(*) FROM activity_logs')->fetchColumn();
$t->assertEquals($expectedTotal, $actualTotal, "E2. All {$expectedTotal} concurrent logs recorded with zero dropped entries");

$dupSeq = (int) $pdo->query('SELECT COUNT(*) FROM (SELECT chain_seq FROM activity_logs GROUP BY chain_seq HAVING COUNT(*) > 1) x')->fetchColumn();
$t->assertEquals(0, $dupSeq, 'E3. Zero duplicate chain_seq positions under concurrent writes');

$resConcurrent = $checker->runVerification(null, false, false);
$t->assertEquals(IntegrityChecker::STATUS_VALID, $resConcurrent['overall_status'], 'E4. Entire concurrently-appended hash chain verifies as VALID with no breaks');

// Cleanup test database
$rootPdo->exec("DROP DATABASE IF EXISTS `{$testDbName}`");

echo "\n==================================================\n";
echo sprintf("TEST SUMMARY: %d PASSED, %d FAILED\n", $t->passed, $t->failed);
echo "==================================================\n";

exit($t->failed > 0 ? 1 : 0);
