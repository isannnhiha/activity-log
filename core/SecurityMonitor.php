<?php
declare(strict_types=1);

require_once __DIR__ . '/Database.php';

/**
 * Security Monitor & Alert Manager
 *
 * Manages security_alerts for tampering, broken hash chains, checkpoint mismatches,
 * brute-force login attempts, and unauthorized access events.
 */
class SecurityMonitor
{
    public const SEVERITY_LOW = 'LOW';
    public const SEVERITY_MEDIUM = 'MEDIUM';
    public const SEVERITY_HIGH = 'HIGH';
    public const SEVERITY_CRITICAL = 'CRITICAL';

    private PDO $pdo;

    public function __construct(?PDO $pdo = null)
    {
        $this->pdo = $pdo ?? Database::getConnection();
    }

    /**
     * Create a security alert in security_alerts.
     */
    public function createAlert(
        string $alertType,
        string $description,
        string $severity = self::SEVERITY_MEDIUM,
        ?int $relatedLogId = null,
        ?string $createdAt = null
    ): int {
        $validSeverities = [
            self::SEVERITY_LOW,
            self::SEVERITY_MEDIUM,
            self::SEVERITY_HIGH,
            self::SEVERITY_CRITICAL,
        ];
        if (!in_array($severity, $validSeverities, true)) {
            $severity = self::SEVERITY_MEDIUM;
        }

        $stmt = $this->pdo->prepare(
            'INSERT INTO security_alerts (alert_type, description, related_log_id, severity, status, created_at)
             VALUES (:alert_type, :description, :related_log_id, :severity, :status, :created_at)'
        );
        $stmt->bindValue(':alert_type', mb_substr(strtoupper(trim($alertType)), 0, 60, 'UTF-8'), PDO::PARAM_STR);
        $stmt->bindValue(':description', $description, PDO::PARAM_STR);
        if ($relatedLogId === null) {
            $stmt->bindValue(':related_log_id', null, PDO::PARAM_NULL);
        } else {
            $stmt->bindValue(':related_log_id', $relatedLogId, PDO::PARAM_INT);
        }
        $stmt->bindValue(':severity', $severity, PDO::PARAM_STR);
        $stmt->bindValue(':status', 'OPEN', PDO::PARAM_STR);
        $stmt->bindValue(':created_at', $createdAt ?? date('Y-m-d H:i:s'), PDO::PARAM_STR);
        $stmt->execute();

        return (int) $this->pdo->lastInsertId();
    }

    /**
     * Mark an alert as REVIEWED without modifying or deleting any activity_logs.
     */
    public function markReviewed(int $alertId, int $reviewerId, string $reviewNotes = ''): bool
    {
        $stmt = $this->pdo->prepare(
            'UPDATE security_alerts
             SET status = :status,
                 reviewed_by = :reviewed_by,
                 reviewed_at = :reviewed_at,
                 review_notes = :review_notes
             WHERE id = :id'
        );
        return $stmt->execute([
            ':status' => 'REVIEWED',
            ':reviewed_by' => $reviewerId,
            ':reviewed_at' => date('Y-m-d H:i:s'),
            ':review_notes' => mb_substr(trim($reviewNotes), 0, 500, 'UTF-8'),
            ':id' => $alertId,
        ]);
    }

    /**
     * Fetch paginated/filtered alerts.
     *
     * @param array<string, mixed> $filters
     * @return array<int, array<string, mixed>>
     */
    public function getAlerts(array $filters = [], int $limit = 20, int $offset = 0): array
    {
        $where = [];
        $params = [];

        if (!empty($filters['status']) && in_array($filters['status'], ['OPEN', 'REVIEWED'], true)) {
            $where[] = 'sa.status = :status';
            $params[':status'] = $filters['status'];
        }
        if (!empty($filters['severity']) && in_array($filters['severity'], ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'], true)) {
            $where[] = 'sa.severity = :severity';
            $params[':severity'] = $filters['severity'];
        }
        if (!empty($filters['search'])) {
            $where[] = '(sa.alert_type LIKE :search OR sa.description LIKE :search)';
            $params[':search'] = '%' . $filters['search'] . '%';
        }

        $whereSql = $where ? ('WHERE ' . implode(' AND ', $where)) : '';

        $sql = "SELECT sa.*, u.username AS reviewer_username
                FROM security_alerts sa
                LEFT JOIN users u ON u.id = sa.reviewed_by
                $whereSql
                ORDER BY FIELD(sa.status, 'OPEN', 'REVIEWED'),
                         FIELD(sa.severity, 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'),
                         sa.created_at DESC, sa.id DESC
                LIMIT :limit OFFSET :offset";

        $stmt = $this->pdo->prepare($sql);
        foreach ($params as $k => $v) {
            $stmt->bindValue($k, $v, PDO::PARAM_STR);
        }
        $stmt->bindValue(':limit', max(1, $limit), PDO::PARAM_INT);
        $stmt->bindValue(':offset', max(0, $offset), PDO::PARAM_INT);
        $stmt->execute();

        return $stmt->fetchAll();
    }

    /**
     * Count alerts matching optional filters.
     *
     * @param array<string, mixed> $filters
     */
    public function countAlerts(array $filters = []): int
    {
        $where = [];
        $params = [];

        if (!empty($filters['status']) && in_array($filters['status'], ['OPEN', 'REVIEWED'], true)) {
            $where[] = 'status = :status';
            $params[':status'] = $filters['status'];
        }
        if (!empty($filters['severity']) && in_array($filters['severity'], ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'], true)) {
            $where[] = 'severity = :severity';
            $params[':severity'] = $filters['severity'];
        }
        if (!empty($filters['search'])) {
            $where[] = '(alert_type LIKE :search OR description LIKE :search)';
            $params[':search'] = '%' . $filters['search'] . '%';
        }

        $whereSql = $where ? ('WHERE ' . implode(' AND ', $where)) : '';
        $stmt = $this->pdo->prepare("SELECT COUNT(*) FROM security_alerts $whereSql");
        $stmt->execute($params);
        return (int) $stmt->fetchColumn();
    }

    public function countOpenAlerts(): int
    {
        return (int) $this->pdo->query("SELECT COUNT(*) FROM security_alerts WHERE status = 'OPEN'")->fetchColumn();
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function getRecentAlerts(int $limit = 5): array
    {
        $stmt = $this->pdo->prepare(
            'SELECT sa.*, u.username AS reviewer_username
             FROM security_alerts sa
             LEFT JOIN users u ON u.id = sa.reviewed_by
             ORDER BY sa.created_at DESC, sa.id DESC
             LIMIT :limit'
        );
        $stmt->bindValue(':limit', max(1, $limit), PDO::PARAM_INT);
        $stmt->execute();
        return $stmt->fetchAll();
    }
}
