<?php
declare(strict_types=1);

require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/HashChain.php';
require_once __DIR__ . '/helpers.php';

/**
 * Centralized Activity Logger
 *
 * Records all security, authentication, user-management, and system activities
 * through HashChain so every entry is cryptographically chained.
 */
class ActivityLogger
{
    // Authentication events
    public const TYPE_LOGIN_SUCCESS = 'LOGIN_SUCCESS';
    public const TYPE_LOGIN_FAILED = 'LOGIN_FAILED';
    public const TYPE_LOGOUT = 'LOGOUT';
    public const TYPE_REGISTER = 'REGISTER';
    public const TYPE_PASSWORD_CHANGE = 'PASSWORD_CHANGE';

    // User Management events
    public const TYPE_CREATE_USER = 'CREATE_USER';
    public const TYPE_UPDATE_USER = 'UPDATE_USER';
    public const TYPE_DELETE_USER = 'DELETE_USER';
    public const TYPE_CHANGE_ROLE = 'CHANGE_ROLE';

    // System events
    public const TYPE_ACCESS_DASHBOARD = 'ACCESS_DASHBOARD';
    public const TYPE_VIEW_ACTIVITY = 'VIEW_ACTIVITY';
    public const TYPE_EXPORT_REPORT = 'EXPORT_REPORT';

    // Security events
    public const TYPE_INTEGRITY_CHECK = 'INTEGRITY_CHECK';
    public const TYPE_TAMPERING_DETECTED = 'TAMPERING_DETECTED';
    public const TYPE_UNAUTHORIZED_ACCESS = 'UNAUTHORIZED_ACCESS';
    public const TYPE_CREATE_CHECKPOINT = 'CREATE_CHECKPOINT';
    public const TYPE_REVIEW_ALERT = 'REVIEW_ALERT';

    private PDO $pdo;
    private HashChain $hashChain;

    public function __construct(?PDO $pdo = null)
    {
        $this->pdo = $pdo ?? Database::getConnection();
        $this->hashChain = new HashChain($this->pdo);
    }

    /**
     * Log an activity into the cryptographic hash chain.
     *
     * @return array<string, mixed>
     */
    public function log(
        string $activityType,
        string $description,
        ?int $userId = null,
        ?string $ipAddress = null,
        ?string $userAgent = null,
        ?string $createdAt = null,
        bool $useSessionUser = true
    ): array {
        if ($userId === null && $useSessionUser && isset($_SESSION['user_id'])) {
            $userId = (int) $_SESSION['user_id'];
        }

        $safeDescription = sanitizeLogDescription($description);
        $ip = $ipAddress ?? getClientIp();
        $ua = $userAgent ?? getUserAgent();
        $timestamp = $createdAt ?? date('Y-m-d H:i:s');

        $entry = $this->hashChain->append(
            $userId,
            $activityType,
            $safeDescription,
            $ip,
            $ua,
            $timestamp
        );

        $this->writeOperationalMirror($entry);

        return $entry;
    }

    /**
     * Write a lightweight non-sensitive operational log line to storage/logs/app.log.
     *
     * @param array<string, mixed> $entry
     */
    private function writeOperationalMirror(array $entry): void
    {
        $logDir = dirname(__DIR__) . '/storage/logs';
        if (!is_dir($logDir) || !is_writable($logDir)) {
            return;
        }
        $line = sprintf(
            "[%s] id=%d seq=%d user=%s type=%s ip=%s hash=%s\n",
            $entry['created_at'],
            $entry['id'],
            $entry['chain_seq'],
            $entry['user_id'] ?? 'null',
            $entry['activity_type'],
            $entry['ip_address'],
            $entry['current_hash']
        );
        @file_put_contents($logDir . '/activity.log', $line, FILE_APPEND | LOCK_EX);
    }

    /**
     * Return all standard activity types for UI filters.
     *
     * @return array<int, string>
     */
    public static function getActivityTypes(): array
    {
        return [
            self::TYPE_LOGIN_SUCCESS,
            self::TYPE_LOGIN_FAILED,
            self::TYPE_LOGOUT,
            self::TYPE_REGISTER,
            self::TYPE_PASSWORD_CHANGE,
            self::TYPE_CREATE_USER,
            self::TYPE_UPDATE_USER,
            self::TYPE_DELETE_USER,
            self::TYPE_CHANGE_ROLE,
            self::TYPE_ACCESS_DASHBOARD,
            self::TYPE_VIEW_ACTIVITY,
            self::TYPE_EXPORT_REPORT,
            self::TYPE_INTEGRITY_CHECK,
            self::TYPE_TAMPERING_DETECTED,
            self::TYPE_UNAUTHORIZED_ACCESS,
            self::TYPE_CREATE_CHECKPOINT,
            self::TYPE_REVIEW_ALERT,
        ];
    }
}
