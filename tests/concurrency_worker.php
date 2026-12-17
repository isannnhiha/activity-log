<?php
declare(strict_types=1);

/**
 * Concurrent Worker Script for Concurrency Testing (Group E)
 * Usage: php tests/concurrency_worker.php <db_name> <worker_id> <iterations>
 */

if (PHP_SAPI !== 'cli') {
    exit(1);
}

$dbName = $argv[1] ?? 'secure_activity_log_test';
$workerId = $argv[2] ?? 'W0';
$iterations = (int) ($argv[3] ?? 10);

putenv('DB_NAME=' . $dbName);
$_ENV['DB_NAME'] = $dbName;
$_SERVER['DB_NAME'] = $dbName;

require_once dirname(__DIR__) . '/config/app.php';
require_once dirname(__DIR__) . '/core/Database.php';
require_once dirname(__DIR__) . '/core/ActivityLogger.php';

$logger = new ActivityLogger();
for ($i = 1; $i <= $iterations; $i++) {
    $logger->log(
        ActivityLogger::TYPE_ACCESS_DASHBOARD,
        "Concurrent log from {$workerId} iteration #{$i}",
        null,
        '127.0.0.1',
        "ConcurrencyWorker/{$workerId}",
        null,
        false
    );
}
echo "OK:{$workerId}:{$iterations}\n";
