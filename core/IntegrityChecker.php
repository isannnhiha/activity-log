<?php
declare(strict_types=1);

require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/HashEngine.php';
require_once __DIR__ . '/CheckpointManager.php';
require_once __DIR__ . '/SecurityMonitor.php';
require_once __DIR__ . '/ActivityLogger.php';

/**
 * Cryptographic Integrity Verification Engine
 *
 * Audits every activity log in sequence from GENESIS_HASH, recomputes SHA-256 hashes,
 * validates chain linkage (previous_hash -> current_hash), detects deletions/insertions/
 * reordering/mutations, and cross-checks trusted HMAC checkpoints.
 *
 * NEVER modifies or repairs tampered log entries.
 */
class IntegrityChecker
{
    public const STATUS_VALID = 'VALID';
    public const STATUS_TAMPERED = 'TAMPERED';
    public const STATUS_CHAIN_BROKEN = 'CHAIN_BROKEN';
    public const STATUS_CHECKPOINT_MISMATCH = 'CHECKPOINT_MISMATCH';
    public const STATUS_UNKNOWN = 'UNKNOWN';

    private PDO $pdo;
    private CheckpointManager $checkpointManager;
    private SecurityMonitor $securityMonitor;

    public function __construct(?PDO $pdo = null)
    {
        $this->pdo = $pdo ?? Database::getConnection();
        $this->checkpointManager = new CheckpointManager($this->pdo);
        $this->securityMonitor = new SecurityMonitor($this->pdo);
    }

    /**
     * Run a full verification across all activity_logs and checkpoints.
     *
     * @return array<string, mixed>
     */
    public function runVerification(
        ?int $checkedByUserId = null,
        bool $saveReport = true,
        bool $logAndAlert = true,
        ?string $overrideSecret = null
    ): array {
        $startTime = microtime(true);
        $checkedAt = date('Y-m-d H:i:s');

        try {
            $stmt = $this->pdo->query(
                'SELECT al.*, u.username
                 FROM activity_logs al
                 LEFT JOIN users u ON u.id = al.user_id
                 ORDER BY al.chain_seq ASC, al.id ASC'
            );
            $logs = $stmt->fetchAll();

            $totalLogs = count($logs);
            $validCount = 0;
            $invalidCount = 0;
            $brokenChainsCount = 0;
            $firstTamperedLogId = null;
            $findings = [];
            $logStatuses = [];

            $expectedPrevHash = HashEngine::getGenesisHash();
            $expectedSeq = 1;

            foreach ($logs as $index => $log) {
                $logId = (int) $log['id'];
                $seq = (int) $log['chain_seq'];
                $storedPrev = strtolower((string) $log['previous_hash']);
                $storedCurr = strtolower((string) $log['current_hash']);
                $computedCurr = HashEngine::generateHash($log, $storedPrev);

                $hashMatches = HashEngine::isValidSha256Format($storedCurr)
                    && hash_equals($computedCurr, $storedCurr);
                $prevMatches = hash_equals($expectedPrevHash, $storedPrev);
                $seqMatches = ($seq === $expectedSeq);

                $rowErrors = [];
                $rowStatus = self::STATUS_VALID;

                if (!$seqMatches) {
                    $rowErrors[] = sprintf(
                        'SEQUENCE_GAP_OR_REORDER: Expected chain_seq #%d, found #%d (indikasi penghapusan, penyisipan, atau perubahan urutan log)',
                        $expectedSeq,
                        $seq
                    );
                    $rowStatus = self::STATUS_CHAIN_BROKEN;
                }

                if (!$prevMatches) {
                    $rowErrors[] = sprintf(
                        'PREVIOUS_HASH_MISMATCH: previous_hash (%s) tidak cocok dengan hash log sebelumnya (%s)',
                        $storedPrev,
                        $expectedPrevHash
                    );
                    $rowStatus = self::STATUS_CHAIN_BROKEN;
                }

                if (!$hashMatches) {
                    $rowErrors[] = 'HASH_MISMATCH: Data log atau current_hash telah dimodifikasi (SHA-256 tidak sesuai)';
                    if ($rowStatus === self::STATUS_VALID) {
                        $rowStatus = self::STATUS_TAMPERED;
                    }
                }

                if ($rowStatus === self::STATUS_VALID) {
                    $validCount++;
                } else {
                    if (!$hashMatches) {
                        $invalidCount++;
                    }
                    if (!$prevMatches || !$seqMatches) {
                        $brokenChainsCount++;
                    }
                    if ($firstTamperedLogId === null) {
                        $firstTamperedLogId = $logId;
                    }
                    $findings[] = [
                        'log_id' => $logId,
                        'chain_seq' => $seq,
                        'error_type' => $rowStatus,
                        'reasons' => $rowErrors,
                        'stored_hash' => $storedCurr,
                        'computed_hash' => $computedCurr,
                        'stored_previous_hash' => $storedPrev,
                        'expected_previous_hash' => $expectedPrevHash,
                        'activity_type' => (string) $log['activity_type'],
                        'created_at' => (string) $log['created_at'],
                    ];
                }

                $logStatuses[$logId] = [
                    'status' => $rowStatus,
                    'hash_matches' => $hashMatches,
                    'prev_matches' => $prevMatches,
                    'seq_matches' => $seqMatches,
                    'computed_hash' => $computedCurr,
                    'expected_previous_hash' => $expectedPrevHash,
                    'errors' => $rowErrors,
                ];

                // Next log must chain from this log's stored current_hash
                $expectedPrevHash = $storedCurr;
                $expectedSeq = $seq + 1;
            }

            // Detect tail truncation via hash_chain_state if logs exist or state > 0
            $stateRow = $this->pdo->query('SELECT last_log_id, last_chain_seq, last_hash FROM hash_chain_state WHERE id = 1')->fetch();
            if ($stateRow && (int) $stateRow['last_chain_seq'] > 0) {
                $actualMaxSeq = $totalLogs > 0 ? (int) $logs[$totalLogs - 1]['chain_seq'] : 0;
                if ($actualMaxSeq < (int) $stateRow['last_chain_seq']) {
                    $brokenChainsCount++;
                    $findings[] = [
                        'log_id' => (int) $stateRow['last_log_id'],
                        'chain_seq' => (int) $stateRow['last_chain_seq'],
                        'error_type' => self::STATUS_CHAIN_BROKEN,
                        'reasons' => [
                            sprintf(
                                'TAIL_LOG_MISSING: hash_chain_state mencatat seq #%d, tetapi log terakhir di database hanya seq #%d (indikasi penghapusan log terakhir)',
                                (int) $stateRow['last_chain_seq'],
                                $actualMaxSeq
                            ),
                        ],
                        'stored_hash' => '',
                        'computed_hash' => '',
                        'stored_previous_hash' => '',
                        'expected_previous_hash' => (string) $stateRow['last_hash'],
                        'activity_type' => 'MISSING_LOG',
                        'created_at' => $checkedAt,
                    ];
                }
            }

            // Verify checkpoint against chain & HMAC
            $checkpointResult = $this->checkpointManager->verifyLatestCheckpoint($overrideSecret);
            $checkpointStatus = (string) $checkpointResult['status'];

            if ($checkpointStatus === 'MISMATCH') {
                $cp = $checkpointResult['checkpoint'];
                $findings[] = [
                    'log_id' => $cp ? (int) $cp['last_log_id'] : null,
                    'chain_seq' => $cp ? (int) $cp['last_chain_seq'] : null,
                    'error_type' => self::STATUS_CHECKPOINT_MISMATCH,
                    'reasons' => [$checkpointResult['reason']],
                    'stored_hash' => $cp ? (string) $cp['last_chain_hash'] : '',
                    'computed_hash' => '',
                    'stored_previous_hash' => '',
                    'expected_previous_hash' => '',
                    'activity_type' => 'CHECKPOINT',
                    'created_at' => $cp ? (string) $cp['created_at'] : $checkedAt,
                ];
            }

            // Determine overall status strictly (never mark VALID if ANY anomaly exists)
            $overallStatus = self::STATUS_VALID;
            if ($checkpointStatus === 'ERROR') {
                $overallStatus = self::STATUS_UNKNOWN;
            } elseif ($brokenChainsCount > 0) {
                $overallStatus = self::STATUS_CHAIN_BROKEN;
            } elseif ($invalidCount > 0) {
                $overallStatus = self::STATUS_TAMPERED;
            } elseif ($checkpointStatus === 'MISMATCH') {
                $overallStatus = self::STATUS_CHECKPOINT_MISMATCH;
            }

            $summary = $this->buildSummary(
                $overallStatus,
                $totalLogs,
                $validCount,
                $invalidCount,
                $brokenChainsCount,
                $checkpointStatus
            );

            $durationMs = (int) round((microtime(true) - $startTime) * 1000);

            $reportId = null;
            if ($saveReport) {
                $reportId = $this->saveReport([
                    'checked_by' => $checkedByUserId,
                    'total_logs_checked' => $totalLogs,
                    'valid_logs' => $validCount,
                    'invalid_logs' => $invalidCount,
                    'broken_chains' => $brokenChainsCount,
                    'checkpoint_status' => $checkpointStatus,
                    'overall_status' => $overallStatus,
                    'first_tampered_log_id' => $firstTamperedLogId,
                    'findings_json' => json_encode($findings, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR),
                    'summary' => $summary,
                    'duration_ms' => $durationMs,
                    'checked_at' => $checkedAt,
                ]);
            }

            if ($logAndAlert) {
                $logger = new ActivityLogger($this->pdo);
                $checkLog = $logger->log(
                    ActivityLogger::TYPE_INTEGRITY_CHECK,
                    sprintf(
                        'Integrity check completed: status=%s, total=%d, valid=%d, invalid=%d, broken=%d, checkpoint=%s',
                        $overallStatus,
                        $totalLogs,
                        $validCount,
                        $invalidCount,
                        $brokenChainsCount,
                        $checkpointStatus
                    ),
                    $checkedByUserId,
                    null,
                    null,
                    null,
                    false
                );

                if (in_array($overallStatus, [self::STATUS_TAMPERED, self::STATUS_CHAIN_BROKEN, self::STATUS_CHECKPOINT_MISMATCH], true)) {
                    $tamperLog = $logger->log(
                        ActivityLogger::TYPE_TAMPERING_DETECTED,
                        sprintf(
                            'SECURITY BREACH: Integrity verification status %s! Findings: %d (first log ID: %s)',
                            $overallStatus,
                            count($findings),
                            $firstTamperedLogId !== null ? '#' . $firstTamperedLogId : 'N/A'
                        ),
                        $checkedByUserId,
                        null,
                        null,
                        null,
                        false
                    );

                    $this->raiseAlertsFromFindings($findings, $overallStatus, (int) $tamperLog['id'], $checkedAt);
                }
            }

            return [
                'report_id' => $reportId,
                'overall_status' => $overallStatus,
                'checkpoint_status' => $checkpointStatus,
                'checkpoint_detail' => $checkpointResult,
                'total_logs_checked' => $totalLogs,
                'valid_logs' => $validCount,
                'invalid_logs' => $invalidCount,
                'broken_chains' => $brokenChainsCount,
                'first_tampered_log_id' => $firstTamperedLogId,
                'findings' => $findings,
                'log_statuses' => $logStatuses,
                'summary' => $summary,
                'duration_ms' => $durationMs,
                'checked_at' => $checkedAt,
            ];
        } catch (Throwable $e) {
            return [
                'report_id' => null,
                'overall_status' => self::STATUS_UNKNOWN,
                'checkpoint_status' => 'ERROR',
                'checkpoint_detail' => null,
                'total_logs_checked' => 0,
                'valid_logs' => 0,
                'invalid_logs' => 0,
                'broken_chains' => 0,
                'first_tampered_log_id' => null,
                'findings' => [[
                    'log_id' => null,
                    'chain_seq' => null,
                    'error_type' => self::STATUS_UNKNOWN,
                    'reasons' => ['Verification error: ' . $e->getMessage()],
                    'stored_hash' => '',
                    'computed_hash' => '',
                    'stored_previous_hash' => '',
                    'expected_previous_hash' => '',
                    'activity_type' => 'SYSTEM',
                    'created_at' => $checkedAt,
                ]],
                'log_statuses' => [],
                'summary' => 'Pemeriksaan integritas tidak dapat diselesaikan: ' . $e->getMessage(),
                'duration_ms' => (int) round((microtime(true) - $startTime) * 1000),
                'checked_at' => $checkedAt,
            ];
        }
    }

    /**
     * Verify a single log row in context of its predecessor.
     *
     * @param array<string, mixed> $log
     * @return array<string, mixed>
     */
    public function verifySingleLogContext(array $log): array
    {
        $seq = (int) $log['chain_seq'];
        $expectedPrev = HashEngine::getGenesisHash();

        if ($seq > 1) {
            $prevStmt = $this->pdo->prepare(
                'SELECT id, chain_seq, current_hash FROM activity_logs WHERE chain_seq < :seq ORDER BY chain_seq DESC LIMIT 1'
            );
            $prevStmt->execute([':seq' => $seq]);
            $prevRow = $prevStmt->fetch();
            $expectedPrev = $prevRow ? strtolower((string) $prevRow['current_hash']) : '';
        }

        $storedPrev = strtolower((string) $log['previous_hash']);
        $storedCurr = strtolower((string) $log['current_hash']);
        $computedCurr = HashEngine::generateHash($log, $storedPrev);

        $hashMatches = HashEngine::isValidSha256Format($storedCurr) && hash_equals($computedCurr, $storedCurr);
        $prevMatches = $expectedPrev !== '' && hash_equals($expectedPrev, $storedPrev);

        $status = self::STATUS_VALID;
        if (!$prevMatches) {
            $status = self::STATUS_CHAIN_BROKEN;
        } elseif (!$hashMatches) {
            $status = self::STATUS_TAMPERED;
        }

        return [
            'status' => $status,
            'hash_matches' => $hashMatches,
            'prev_matches' => $prevMatches,
            'stored_hash' => $storedCurr,
            'computed_hash' => $computedCurr,
            'stored_previous_hash' => $storedPrev,
            'expected_previous_hash' => $expectedPrev,
            'canonical_json' => HashEngine::serializeCanonical(HashEngine::buildCanonicalData($log)),
        ];
    }

    /**
     * Get the latest verification report from database.
     *
     * @return array<string, mixed>|null
     */
    public function getLatestReport(): ?array
    {
        $stmt = $this->pdo->query(
            'SELECT vr.*, u.username AS checker_username
             FROM verification_reports vr
             LEFT JOIN users u ON u.id = vr.checked_by
             ORDER BY vr.id DESC
             LIMIT 1'
        );
        $row = $stmt->fetch();
        return $row ?: null;
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function getReports(int $limit = 30, int $offset = 0): array
    {
        $stmt = $this->pdo->prepare(
            'SELECT vr.*, u.username AS checker_username
             FROM verification_reports vr
             LEFT JOIN users u ON u.id = vr.checked_by
             ORDER BY vr.id DESC
             LIMIT :limit OFFSET :offset'
        );
        $stmt->bindValue(':limit', max(1, $limit), PDO::PARAM_INT);
        $stmt->bindValue(':offset', max(0, $offset), PDO::PARAM_INT);
        $stmt->execute();
        return $stmt->fetchAll();
    }

    public function getReportById(int $id): ?array
    {
        $stmt = $this->pdo->prepare(
            'SELECT vr.*, u.username AS checker_username
             FROM verification_reports vr
             LEFT JOIN users u ON u.id = vr.checked_by
             WHERE vr.id = :id
             LIMIT 1'
        );
        $stmt->execute([':id' => $id]);
        $row = $stmt->fetch();
        return $row ?: null;
    }

    /**
     * @param array<string, mixed> $data
     */
    private function saveReport(array $data): int
    {
        $stmt = $this->pdo->prepare(
            'INSERT INTO verification_reports
                (checked_by, total_logs_checked, valid_logs, invalid_logs, broken_chains,
                 checkpoint_status, overall_status, first_tampered_log_id, findings_json, summary, duration_ms, checked_at)
             VALUES
                (:checked_by, :total_logs_checked, :valid_logs, :invalid_logs, :broken_chains,
                 :checkpoint_status, :overall_status, :first_tampered_log_id, :findings_json, :summary, :duration_ms, :checked_at)'
        );
        $stmt->execute([
            ':checked_by' => $data['checked_by'],
            ':total_logs_checked' => $data['total_logs_checked'],
            ':valid_logs' => $data['valid_logs'],
            ':invalid_logs' => $data['invalid_logs'],
            ':broken_chains' => $data['broken_chains'],
            ':checkpoint_status' => $data['checkpoint_status'],
            ':overall_status' => $data['overall_status'],
            ':first_tampered_log_id' => $data['first_tampered_log_id'],
            ':findings_json' => $data['findings_json'],
            ':summary' => $data['summary'],
            ':duration_ms' => $data['duration_ms'],
            ':checked_at' => $data['checked_at'],
        ]);

        return (int) $this->pdo->lastInsertId();
    }

    /**
     * @param array<int, array<string, mixed>> $findings
     */
    private function raiseAlertsFromFindings(array $findings, string $overallStatus, int $fallbackLogId, string $checkedAt): void
    {
        foreach ($findings as $finding) {
            $relatedId = $finding['log_id'] !== null ? (int) $finding['log_id'] : $fallbackLogId;
            $errorType = (string) ($finding['error_type'] ?? $overallStatus);
            $alertType = match ($errorType) {
                self::STATUS_CHAIN_BROKEN => 'HASH_CHAIN_BROKEN',
                self::STATUS_CHECKPOINT_MISMATCH => 'CHECKPOINT_MISMATCH',
                default => 'HASH_TAMPERING_DETECTED',
            };

            // Avoid creating duplicate OPEN alerts for the same log and alert type
            $dupCheck = $this->pdo->prepare(
                "SELECT id FROM security_alerts
                 WHERE alert_type = :type AND status = 'OPEN' AND related_log_id <=> :log_id
                 LIMIT 1"
            );
            $dupCheck->execute([':type' => $alertType, ':log_id' => $relatedId]);
            if ($dupCheck->fetch()) {
                continue;
            }

            $reasonText = implode(' | ', $finding['reasons'] ?? ['Integrity anomaly detected']);
            $this->securityMonitor->createAlert(
                $alertType,
                sprintf('Log #%s (seq #%s): %s', (string) ($finding['log_id'] ?? '?'), (string) ($finding['chain_seq'] ?? '?'), $reasonText),
                SecurityMonitor::SEVERITY_CRITICAL,
                $relatedId,
                $checkedAt
            );
        }
    }

    private function buildSummary(
        string $overallStatus,
        int $totalLogs,
        int $validCount,
        int $invalidCount,
        int $brokenChainsCount,
        string $checkpointStatus
    ): string {
        if ($totalLogs === 0) {
            return 'Belum ada log aktivitas di database untuk diverifikasi.';
        }

        return match ($overallStatus) {
            self::STATUS_VALID => sprintf(
                'Seluruh %d log valid dan rantai hash SHA-256 utuh. Status checkpoint: %s.',
                $totalLogs,
                $checkpointStatus
            ),
            self::STATUS_TAMPERED => sprintf(
                'MANIPULASI TERDETEKSI: %d dari %d log memiliki ketidaksesuaian hash SHA-256 (valid: %d, checkpoint: %s).',
                $invalidCount,
                $totalLogs,
                $validCount,
                $checkpointStatus
            ),
            self::STATUS_CHAIN_BROKEN => sprintf(
                'RANTAI HASH TERPUTUS: Ditemukan %d kerusakan rantai dan %d hash tidak valid dari %d log.',
                $brokenChainsCount,
                $invalidCount,
                $totalLogs
            ),
            self::STATUS_CHECKPOINT_MISMATCH => sprintf(
                'CHECKPOINT MISMATCH: Rantai %d log konsisten secara lokal, tetapi tidak cocok dengan checkpoint HMAC tepercaya.',
                $totalLogs
            ),
            default => 'Status integritas UNKNOWN: pemeriksaan checkpoint atau database mengalami kendala.',
        };
    }
}
