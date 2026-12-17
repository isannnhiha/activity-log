<?php
declare(strict_types=1);

require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/HashEngine.php';

/**
 * Cryptographic Hash Chain Manager
 *
 * Appends immutable activity log entries using InnoDB transactions and
 * SELECT ... FOR UPDATE row locking on hash_chain_state so concurrent requests
 * can never read the same previous_hash or fork the chain.
 */
class HashChain
{
    private PDO $pdo;

    public function __construct(?PDO $pdo = null)
    {
        $this->pdo = $pdo ?? Database::getConnection();
    }

    /**
     * Append a new log entry atomically to the hash chain.
     *
     * @return array<string, mixed> The newly inserted activity_logs row.
     */
    public function append(
        ?int $userId,
        string $activityType,
        string $description,
        string $ipAddress,
        string $userAgent,
        ?string $createdAt = null
    ): array {
        $timestamp = $createdAt ?? date('Y-m-d H:i:s');
        $userAgent = mb_substr($userAgent, 0, 512, 'UTF-8');
        $ipAddress = mb_substr($ipAddress, 0, 45, 'UTF-8');
        $activityType = mb_substr(strtoupper(trim($activityType)), 0, 50, 'UTF-8');

        $maxRetries = 3;
        $attempt = 0;

        while (true) {
            $attempt++;
            $startedTransaction = false;

            try {
                if (!$this->pdo->inTransaction()) {
                    $this->pdo->beginTransaction();
                    $startedTransaction = true;
                }

                // Acquire exclusive row lock on the chain head state
                $stmtState = $this->pdo->prepare(
                    'SELECT last_log_id, last_chain_seq, last_hash
                     FROM hash_chain_state
                     WHERE id = 1
                     FOR UPDATE'
                );
                $stmtState->execute();
                $state = $stmtState->fetch();

                if (!$state) {
                    // Initialize state row if missing
                    $genesis = HashEngine::getGenesisHash();
                    $initStmt = $this->pdo->prepare(
                        'INSERT INTO hash_chain_state (id, last_log_id, last_chain_seq, last_hash, updated_at)
                         VALUES (1, 0, 0, :genesis, :updated_at)'
                    );
                    $initStmt->execute([
                        ':genesis' => $genesis,
                        ':updated_at' => $timestamp,
                    ]);
                    $state = [
                        'last_log_id' => 0,
                        'last_chain_seq' => 0,
                        'last_hash' => $genesis,
                    ];
                }

                // Guard against PK/seq collision even if external DB tampering occurred
                $maxStmt = $this->pdo->query(
                    'SELECT COALESCE(MAX(id), 0) AS max_id, COALESCE(MAX(chain_seq), 0) AS max_seq FROM activity_logs'
                );
                $maxRow = $maxStmt->fetch() ?: ['max_id' => 0, 'max_seq' => 0];

                $nextId = max((int) $state['last_log_id'], (int) $maxRow['max_id']) + 1;
                $nextSeq = max((int) $state['last_chain_seq'], (int) $maxRow['max_seq']) + 1;
                $previousHash = strtolower((string) $state['last_hash']);

                $canonicalInput = [
                    'id' => $nextId,
                    'chain_seq' => $nextSeq,
                    'user_id' => $userId,
                    'activity_type' => $activityType,
                    'description' => $description,
                    'ip_address' => $ipAddress,
                    'user_agent' => $userAgent,
                    'created_at' => $timestamp,
                    'previous_hash' => $previousHash,
                ];

                $currentHash = HashEngine::generateHash($canonicalInput, $previousHash);

                $insertStmt = $this->pdo->prepare(
                    'INSERT INTO activity_logs
                        (id, chain_seq, user_id, activity_type, description, ip_address, user_agent, created_at, previous_hash, current_hash)
                     VALUES
                        (:id, :chain_seq, :user_id, :activity_type, :description, :ip_address, :user_agent, :created_at, :previous_hash, :current_hash)'
                );

                $insertStmt->bindValue(':id', $nextId, PDO::PARAM_INT);
                $insertStmt->bindValue(':chain_seq', $nextSeq, PDO::PARAM_INT);
                if ($userId === null) {
                    $insertStmt->bindValue(':user_id', null, PDO::PARAM_NULL);
                } else {
                    $insertStmt->bindValue(':user_id', $userId, PDO::PARAM_INT);
                }
                $insertStmt->bindValue(':activity_type', $activityType, PDO::PARAM_STR);
                $insertStmt->bindValue(':description', $description, PDO::PARAM_STR);
                $insertStmt->bindValue(':ip_address', $ipAddress, PDO::PARAM_STR);
                $insertStmt->bindValue(':user_agent', $userAgent, PDO::PARAM_STR);
                $insertStmt->bindValue(':created_at', $timestamp, PDO::PARAM_STR);
                $insertStmt->bindValue(':previous_hash', $previousHash, PDO::PARAM_STR);
                $insertStmt->bindValue(':current_hash', $currentHash, PDO::PARAM_STR);
                $insertStmt->execute();

                $updateState = $this->pdo->prepare(
                    'UPDATE hash_chain_state
                     SET last_log_id = :last_log_id,
                         last_chain_seq = :last_chain_seq,
                         last_hash = :last_hash,
                         updated_at = :updated_at
                     WHERE id = 1'
                );
                $updateState->execute([
                    ':last_log_id' => $nextId,
                    ':last_chain_seq' => $nextSeq,
                    ':last_hash' => $currentHash,
                    ':updated_at' => $timestamp,
                ]);

                if ($startedTransaction) {
                    $this->pdo->commit();
                }

                $canonicalInput['current_hash'] = $currentHash;
                return $canonicalInput;
            } catch (PDOException $e) {
                if ($startedTransaction && $this->pdo->inTransaction()) {
                    $this->pdo->rollBack();
                }

                // Retry on InnoDB deadlock (1213) or lock wait timeout (1205)
                $errorCode = (int) ($e->errorInfo[1] ?? 0);
                if ($startedTransaction && $attempt < $maxRetries && in_array($errorCode, [1213, 1205], true)) {
                    usleep(25000 * $attempt);
                    continue;
                }

                throw $e;
            } catch (Throwable $e) {
                if ($startedTransaction && $this->pdo->inTransaction()) {
                    $this->pdo->rollBack();
                }
                throw $e;
            }
        }
    }

    /**
     * Fetch the current tail state of the chain without modifying it.
     *
     * @return array<string, mixed>
     */
    public function getChainHead(): array
    {
        $stmt = $this->pdo->query(
            'SELECT id, chain_seq, current_hash, previous_hash, created_at
             FROM activity_logs
             ORDER BY chain_seq DESC, id DESC
             LIMIT 1'
        );
        $lastLog = $stmt->fetch();

        $countStmt = $this->pdo->query('SELECT COUNT(*) FROM activity_logs');
        $totalLogs = (int) $countStmt->fetchColumn();

        if (!$lastLog) {
            return [
                'last_log_id' => 0,
                'last_chain_seq' => 0,
                'last_hash' => HashEngine::getGenesisHash(),
                'total_logs' => 0,
                'last_created_at' => null,
            ];
        }

        return [
            'last_log_id' => (int) $lastLog['id'],
            'last_chain_seq' => (int) $lastLog['chain_seq'],
            'last_hash' => (string) $lastLog['current_hash'],
            'total_logs' => $totalLogs,
            'last_created_at' => (string) $lastLog['created_at'],
        ];
    }
}
