<?php
declare(strict_types=1);

require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/HashEngine.php';
require_once __DIR__ . '/HashChain.php';
require_once __DIR__ . '/ActivityLogger.php';

/**
 * Cryptographic Checkpoint Manager
 *
 * Signs chain tail states with HMAC-SHA-256 using an external secret key
 * (CHECKPOINT_HMAC_SECRET) that is never stored in source code or the database.
 */
class CheckpointManager
{
    private PDO $pdo;
    private HashChain $hashChain;

    public function __construct(?PDO $pdo = null)
    {
        $this->pdo = $pdo ?? Database::getConnection();
        $this->hashChain = new HashChain($this->pdo);
    }

    /**
     * Retrieve the HMAC secret key from environment configuration.
     */
    public function getSecretKey(): ?string
    {
        $secret = env('CHECKPOINT_HMAC_SECRET');
        if (!is_string($secret)) {
            return null;
        }
        $secret = trim($secret);
        if ($secret === '' || str_starts_with($secret, 'REPLACE_WITH_') || strlen($secret) < 32) {
            return null;
        }
        return $secret;
    }

    /**
     * Describe key availability and source without exposing the secret itself.
     *
     * @return array{configured: bool, source: string, message: string}
     */
    public function getSecretKeyStatus(): array
    {
        $raw = env('CHECKPOINT_HMAC_SECRET');
        $source = envSource('CHECKPOINT_HMAC_SECRET');

        if (!is_string($raw) || trim($raw) === '' || str_starts_with(trim($raw), 'REPLACE_WITH_')) {
            return [
                'configured' => false,
                'source' => 'missing',
                'message' => 'CHECKPOINT_HMAC_SECRET belum dikonfigurasi pada environment. Buat secret minimal 32 karakter di file environment eksternal.',
            ];
        }

        if (strlen(trim($raw)) < 32) {
            return [
                'configured' => false,
                'source' => $source,
                'message' => 'CHECKPOINT_HMAC_SECRET terlalu pendek (minimal 32 karakter).',
            ];
        }

        $sourceLabel = match ($source) {
            'system_env' => 'OS / Apache Environment Variable (Recommended)',
            'external_file' => 'External Env File Outside Document Root (Recommended)',
            'local_env' => 'Local .env File (Development Mode - Move Outside Docroot for Production)',
            default => 'Environment Configuration',
        };

        return [
            'configured' => true,
            'source' => $source,
            'message' => 'Secret key aktif dari: ' . $sourceLabel,
        ];
    }

    /**
     * Build canonical payload signed by HMAC-SHA-256.
     *
     * @return array<string, int|string>
     */
    public static function buildCheckpointPayload(
        int $lastLogId,
        int $lastChainSeq,
        string $lastChainHash,
        int $totalLogs,
        string $createdAt
    ): array {
        return [
            'last_log_id' => $lastLogId,
            'last_chain_seq' => $lastChainSeq,
            'last_chain_hash' => strtolower($lastChainHash),
            'total_logs' => $totalLogs,
            'created_at' => $createdAt,
        ];
    }

    /**
     * Create and sign a new integrity checkpoint for the current hash chain head.
     *
     * @return array{success: bool, message: string, checkpoint?: array<string, mixed>}
     */
    public function createCheckpoint(int $adminUserId, string $notes = '', bool $logEvent = true): array
    {
        $secret = $this->getSecretKey();
        if ($secret === null) {
            return [
                'success' => false,
                'message' => 'Tidak dapat membuat checkpoint: CHECKPOINT_HMAC_SECRET belum dikonfigurasi dengan benar (minimal 32 karakter).',
            ];
        }

        $head = $this->hashChain->getChainHead();
        if ($head['total_logs'] === 0) {
            return [
                'success' => false,
                'message' => 'Belum ada activity log untuk dijadikan checkpoint.',
            ];
        }

        $createdAt = date('Y-m-d H:i:s');
        $payload = self::buildCheckpointPayload(
            (int) $head['last_log_id'],
            (int) $head['last_chain_seq'],
            (string) $head['last_hash'],
            (int) $head['total_logs'],
            $createdAt
        );

        $signature = HashEngine::generateHmac($payload, $secret);
        $cleanNotes = mb_substr(trim($notes), 0, 255, 'UTF-8');

        $stmt = $this->pdo->prepare(
            'INSERT INTO integrity_checkpoints
                (last_log_id, last_chain_seq, last_chain_hash, total_logs, hmac_signature, created_by, notes, created_at)
             VALUES
                (:last_log_id, :last_chain_seq, :last_chain_hash, :total_logs, :hmac_signature, :created_by, :notes, :created_at)'
        );
        $stmt->execute([
            ':last_log_id' => $payload['last_log_id'],
            ':last_chain_seq' => $payload['last_chain_seq'],
            ':last_chain_hash' => $payload['last_chain_hash'],
            ':total_logs' => $payload['total_logs'],
            ':hmac_signature' => $signature,
            ':created_by' => $adminUserId,
            ':notes' => $cleanNotes !== '' ? $cleanNotes : null,
            ':created_at' => $createdAt,
        ]);

        $checkpointId = (int) $this->pdo->lastInsertId();
        $checkpoint = $this->getCheckpointById($checkpointId);

        if ($checkpoint !== null) {
            $this->writeIndependentMirror($checkpoint);
        }

        if ($logEvent) {
            $logger = new ActivityLogger($this->pdo);
            $logger->log(
                ActivityLogger::TYPE_CREATE_CHECKPOINT,
                sprintf(
                    'Created signed checkpoint #%d anchoring log ID #%d (seq #%d)',
                    $checkpointId,
                    $payload['last_log_id'],
                    $payload['last_chain_seq']
                ),
                $adminUserId,
                null,
                null,
                null,
                false
            );
        }

        return [
            'success' => true,
            'message' => sprintf('Checkpoint #%d berhasil dibuat dan ditandatangani dengan HMAC-SHA-256.', $checkpointId),
            'checkpoint' => $checkpoint ?? [],
        ];
    }

    /**
     * Verify a single checkpoint record's HMAC signature and alignment with activity_logs.
     *
     * @param array<string, mixed> $checkpoint
     * @return array{status: string, hmac_valid: bool, chain_match: bool, reason: string}
     */
    public function verifyCheckpoint(array $checkpoint, ?string $overrideSecret = null): array
    {
        $secret = $overrideSecret ?? $this->getSecretKey();
        if ($secret === null || strlen($secret) < 32) {
            return [
                'status' => 'ERROR',
                'hmac_valid' => false,
                'chain_match' => false,
                'reason' => 'CHECKPOINT_HMAC_SECRET tidak tersedia atau tidak valid untuk verifikasi.',
            ];
        }

        $payload = self::buildCheckpointPayload(
            (int) $checkpoint['last_log_id'],
            (int) $checkpoint['last_chain_seq'],
            (string) $checkpoint['last_chain_hash'],
            (int) $checkpoint['total_logs'],
            (string) $checkpoint['created_at']
        );

        $hmacValid = HashEngine::verifyHmac($payload, $secret, (string) $checkpoint['hmac_signature']);
        if (!$hmacValid) {
            return [
                'status' => 'MISMATCH',
                'hmac_valid' => false,
                'chain_match' => false,
                'reason' => 'HMAC-SHA-256 signature tidak valid (checkpoint dimodifikasi atau secret key berbeda).',
            ];
        }

        // Verify referenced log exists with exact chain_seq and current_hash
        $stmt = $this->pdo->prepare(
            'SELECT id, chain_seq, current_hash
             FROM activity_logs
             WHERE id = :id AND chain_seq = :seq
             LIMIT 1'
        );
        $stmt->execute([
            ':id' => (int) $checkpoint['last_log_id'],
            ':seq' => (int) $checkpoint['last_chain_seq'],
        ]);
        $log = $stmt->fetch();

        if (!$log) {
            return [
                'status' => 'MISMATCH',
                'hmac_valid' => true,
                'chain_match' => false,
                'reason' => sprintf(
                    'Log referensi #%d (seq #%d) tidak ditemukan dalam activity_logs.',
                    (int) $checkpoint['last_log_id'],
                    (int) $checkpoint['last_chain_seq']
                ),
            ];
        }

        $chainMatch = HashEngine::equals(
            (string) $checkpoint['last_chain_hash'],
            (string) $log['current_hash']
        );

        if (!$chainMatch) {
            return [
                'status' => 'MISMATCH',
                'hmac_valid' => true,
                'chain_match' => false,
                'reason' => sprintf(
                    'Hash rantai pada log #%d tidak cocok dengan checkpoint tepercaya.',
                    (int) $checkpoint['last_log_id']
                ),
            ];
        }

        // Also ensure count of logs up to last_chain_seq equals checkpoint.total_logs
        $countStmt = $this->pdo->prepare(
            'SELECT COUNT(*) FROM activity_logs WHERE chain_seq <= :seq'
        );
        $countStmt->execute([':seq' => (int) $checkpoint['last_chain_seq']]);
        $actualCountUpToSeq = (int) $countStmt->fetchColumn();

        if ($actualCountUpToSeq !== (int) $checkpoint['total_logs']) {
            return [
                'status' => 'MISMATCH',
                'hmac_valid' => true,
                'chain_match' => false,
                'reason' => sprintf(
                    'Jumlah log hingga seq #%d (%d) berbeda dari checkpoint (%d).',
                    (int) $checkpoint['last_chain_seq'],
                    $actualCountUpToSeq,
                    (int) $checkpoint['total_logs']
                ),
            ];
        }

        return [
            'status' => 'VALID',
            'hmac_valid' => true,
            'chain_match' => true,
            'reason' => 'HMAC signature valid dan hash rantai cocok dengan activity_logs.',
        ];
    }

    /**
     * Verify the latest checkpoint (used by IntegrityChecker).
     *
     * @return array<string, mixed>
     */
    public function verifyLatestCheckpoint(?string $overrideSecret = null): array
    {
        $latest = $this->getLatestCheckpoint();
        if ($latest === null) {
            return [
                'status' => 'NO_CHECKPOINT',
                'checkpoint' => null,
                'hmac_valid' => null,
                'chain_match' => null,
                'reason' => 'Belum ada checkpoint yang tersimpan.',
            ];
        }

        $result = $this->verifyCheckpoint($latest, $overrideSecret);
        $result['checkpoint'] = $latest;
        return $result;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function getLatestCheckpoint(): ?array
    {
        $stmt = $this->pdo->query(
            'SELECT ic.*, u.username AS creator_username
             FROM integrity_checkpoints ic
             LEFT JOIN users u ON u.id = ic.created_by
             ORDER BY ic.id DESC
             LIMIT 1'
        );
        $row = $stmt->fetch();
        return $row ?: null;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function getCheckpointById(int $id): ?array
    {
        $stmt = $this->pdo->prepare(
            'SELECT ic.*, u.username AS creator_username
             FROM integrity_checkpoints ic
             LEFT JOIN users u ON u.id = ic.created_by
             WHERE ic.id = :id
             LIMIT 1'
        );
        $stmt->execute([':id' => $id]);
        $row = $stmt->fetch();
        return $row ?: null;
    }

    /**
     * Return checkpoint history along with live verification result per checkpoint.
     *
     * @return array<int, array<string, mixed>>
     */
    public function getCheckpointsWithVerification(int $limit = 50): array
    {
        $stmt = $this->pdo->prepare(
            'SELECT ic.*, u.username AS creator_username
             FROM integrity_checkpoints ic
             LEFT JOIN users u ON u.id = ic.created_by
             ORDER BY ic.id DESC
             LIMIT :limit'
        );
        $stmt->bindValue(':limit', max(1, $limit), PDO::PARAM_INT);
        $stmt->execute();
        $rows = $stmt->fetchAll();

        foreach ($rows as &$row) {
            $row['verification'] = $this->verifyCheckpoint($row);
        }

        return $rows;
    }

    /**
     * Mirror checkpoint record to an independent append-only file if configured.
     *
     * @param array<string, mixed> $checkpoint
     */
    private function writeIndependentMirror(array $checkpoint): void
    {
        $dir = (string) env('CHECKPOINT_BACKUP_DIR', '');
        if ($dir === '') {
            $dir = dirname(__DIR__) . '/storage/logs';
        }
        if (!is_dir($dir) || !is_writable($dir)) {
            return;
        }
        $file = rtrim($dir, '/\\') . DIRECTORY_SEPARATOR . 'checkpoints_mirror.jsonl';
        $record = json_encode([
            'id' => (int) $checkpoint['id'],
            'last_log_id' => (int) $checkpoint['last_log_id'],
            'last_chain_seq' => (int) $checkpoint['last_chain_seq'],
            'last_chain_hash' => (string) $checkpoint['last_chain_hash'],
            'total_logs' => (int) $checkpoint['total_logs'],
            'hmac_signature' => (string) $checkpoint['hmac_signature'],
            'created_at' => (string) $checkpoint['created_at'],
        ], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
        @file_put_contents($file, $record . PHP_EOL, FILE_APPEND | LOCK_EX);
    }
}
