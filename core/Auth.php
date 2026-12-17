<?php
declare(strict_types=1);

require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/ActivityLogger.php';
require_once __DIR__ . '/SecurityMonitor.php';
require_once __DIR__ . '/helpers.php';

/**
 * Authentication, Session Management, Rate Limiting & RBAC
 */
class Auth
{
    private PDO $pdo;
    private ActivityLogger $logger;
    private SecurityMonitor $monitor;
    private int $maxAttempts;
    private int $lockoutSeconds;

    public function __construct(?PDO $pdo = null)
    {
        $this->pdo = $pdo ?? Database::getConnection();
        $this->logger = new ActivityLogger($this->pdo);
        $this->monitor = new SecurityMonitor($this->pdo);
        $this->maxAttempts = (int) env('MAX_LOGIN_ATTEMPTS', 5);
        $this->lockoutSeconds = (int) env('LOGIN_LOCKOUT_SECONDS', 900);
    }

    /**
     * Check whether at least one active administrator exists.
     */
    public function hasAnyAdmin(): bool
    {
        $stmt = $this->pdo->query(
            "SELECT COUNT(*) FROM users WHERE role = 'admin' AND status = 'active'"
        );
        return (int) $stmt->fetchColumn() > 0;
    }

    /**
     * Check whether public self-registration is enabled by an administrator.
     */
    public function isRegistrationEnabled(): bool
    {
        try {
            $stmt = $this->pdo->prepare(
                "SELECT setting_value FROM app_settings WHERE setting_key = 'allow_public_registration' LIMIT 1"
            );
            $stmt->execute();
            $val = $stmt->fetchColumn();
            if ($val !== false) {
                return $val === '1' || strtolower((string) $val) === 'true';
            }
        } catch (Throwable) {
            // Fall back to config if settings table is not yet populated
        }

        return filter_var(env('ALLOW_PUBLIC_REGISTRATION', 'false'), FILTER_VALIDATE_BOOLEAN);
    }

    /**
     * Toggle public registration setting.
     */
    public function setRegistrationEnabled(bool $enabled, int $adminUserId): void
    {
        $stmt = $this->pdo->prepare(
            "INSERT INTO app_settings (setting_key, setting_value, updated_by)
             VALUES ('allow_public_registration', :val, :uid)
             ON DUPLICATE KEY UPDATE setting_value = VALUES(setting_value), updated_by = VALUES(updated_by)"
        );
        $stmt->execute([
            ':val' => $enabled ? '1' : '0',
            ':uid' => $adminUserId,
        ]);
    }

    /**
     * Check login rate limit for a given identifier and client IP.
     *
     * @return array{blocked: bool, attempts: int, remaining_seconds: int}
     */
    public function checkRateLimit(string $identifier, string $ipAddress): array
    {
        $normalizedId = strtolower(trim($identifier));
        $windowStart = date('Y-m-d H:i:s', time() - $this->lockoutSeconds);

        // Count consecutive failed attempts since last success within lockout window
        $stmtLastSuccess = $this->pdo->prepare(
            'SELECT MAX(attempted_at) FROM login_attempts
             WHERE was_successful = 1
               AND (identifier = :identifier OR ip_address = :ip)'
        );
        $stmtLastSuccess->execute([
            ':identifier' => $normalizedId,
            ':ip' => $ipAddress,
        ]);
        $lastSuccess = $stmtLastSuccess->fetchColumn();
        $effectiveSince = ($lastSuccess && $lastSuccess > $windowStart) ? $lastSuccess : $windowStart;

        $stmt = $this->pdo->prepare(
            'SELECT COUNT(*) AS cnt, MAX(attempted_at) AS last_attempt
             FROM login_attempts
             WHERE was_successful = 0
               AND attempted_at >= :since
               AND (identifier = :identifier OR ip_address = :ip)'
        );
        $stmt->execute([
            ':since' => $effectiveSince,
            ':identifier' => $normalizedId,
            ':ip' => $ipAddress,
        ]);
        $row = $stmt->fetch() ?: ['cnt' => 0, 'last_attempt' => null];
        $attempts = (int) $row['cnt'];

        if ($attempts >= $this->maxAttempts && !empty($row['last_attempt'])) {
            $elapsed = time() - strtotime((string) $row['last_attempt']);
            $remaining = max(1, $this->lockoutSeconds - $elapsed);
            return [
                'blocked' => true,
                'attempts' => $attempts,
                'remaining_seconds' => $remaining,
            ];
        }

        return [
            'blocked' => false,
            'attempts' => $attempts,
            'remaining_seconds' => 0,
        ];
    }

    /**
     * Authenticate a user by username or email + password.
     *
     * @return array{success: bool, message: string, user?: array<string, mixed>}
     */
    public function login(string $identifier, string $password, ?string $ipAddress = null, ?string $userAgent = null): array
    {
        $identifier = trim($identifier);
        $ip = $ipAddress ?? getClientIp();
        $ua = $userAgent ?? getUserAgent();

        if ($identifier === '' || $password === '') {
            return ['success' => false, 'message' => 'Username/email dan password wajib diisi.'];
        }

        $rate = $this->checkRateLimit($identifier, $ip);
        if ($rate['blocked']) {
            $minutes = (int) ceil($rate['remaining_seconds'] / 60);
            $log = $this->logger->log(
                ActivityLogger::TYPE_LOGIN_FAILED,
                sprintf('Login blocked by rate limiter for identifier "%s" (%d failed attempts)', $identifier, $rate['attempts']),
                null,
                $ip,
                $ua,
                null,
                false
            );
            $this->monitor->createAlert(
                'LOGIN_RATE_LIMIT_EXCEEDED',
                sprintf('Brute-force protection triggered for identifier "%s" from IP %s', $identifier, $ip),
                SecurityMonitor::SEVERITY_HIGH,
                (int) $log['id']
            );
            return [
                'success' => false,
                'message' => sprintf('Terlalu banyak percobaan login gagal. Coba lagi dalam %d menit.', $minutes),
            ];
        }

        $stmt = $this->pdo->prepare(
            "SELECT * FROM users
             WHERE (username = :username OR email = :email)
               AND status != 'deleted'
             LIMIT 1"
        );
        $stmt->execute([
            ':username' => $identifier,
            ':email' => $identifier,
        ]);
        $user = $stmt->fetch();

        if (!$user || !password_verify($password, (string) $user['password_hash'])) {
            $this->recordAttempt($identifier, $ip, false);
            $matchedUserId = $user ? (int) $user['id'] : null;

            $log = $this->logger->log(
                ActivityLogger::TYPE_LOGIN_FAILED,
                sprintf('Failed login attempt for identifier "%s"', $identifier),
                $matchedUserId,
                $ip,
                $ua,
                null,
                false
            );

            $afterRate = $this->checkRateLimit($identifier, $ip);
            if ($afterRate['attempts'] >= $this->maxAttempts) {
                $this->monitor->createAlert(
                    'MULTIPLE_FAILED_LOGINS',
                    sprintf('Reached %d consecutive failed login attempts for "%s" from IP %s', $afterRate['attempts'], $identifier, $ip),
                    SecurityMonitor::SEVERITY_HIGH,
                    (int) $log['id']
                );
            }

            return ['success' => false, 'message' => 'Username/email atau password salah.'];
        }

        if ($user['status'] !== 'active') {
            $this->recordAttempt($identifier, $ip, false);
            $this->logger->log(
                ActivityLogger::TYPE_LOGIN_FAILED,
                sprintf('Login rejected for inactive account "%s"', $user['username']),
                (int) $user['id'],
                $ip,
                $ua,
                null,
                false
            );
            return ['success' => false, 'message' => 'Akun Anda berstatus nonaktif. Hubungi administrator.'];
        }

        // Transparently rehash if algorithm cost changes in PHP
        if (password_needs_rehash((string) $user['password_hash'], PASSWORD_DEFAULT)) {
            $newHash = password_hash($password, PASSWORD_DEFAULT);
            $rehashStmt = $this->pdo->prepare('UPDATE users SET password_hash = :hash WHERE id = :id');
            $rehashStmt->execute([':hash' => $newHash, ':id' => (int) $user['id']]);
        }

        $this->recordAttempt($identifier, $ip, true);

        $updateLogin = $this->pdo->prepare('UPDATE users SET last_login_at = :ts WHERE id = :id');
        $updateLogin->execute([
            ':ts' => date('Y-m-d H:i:s'),
            ':id' => (int) $user['id'],
        ]);

        // Establish authenticated session cleanly
        if (PHP_SAPI !== 'cli') {
            initSecureSession();
            session_regenerate_id(true);
            $_SESSION['user_id'] = (int) $user['id'];
            $_SESSION['username'] = (string) $user['username'];
            $_SESSION['full_name'] = (string) $user['full_name'];
            $_SESSION['email'] = (string) $user['email'];
            $_SESSION['role'] = (string) $user['role'];
            $_SESSION['last_activity'] = time();
            $_SESSION['_csrf_token'] = bin2hex(random_bytes(32));
        }

        $this->logger->log(
            ActivityLogger::TYPE_LOGIN_SUCCESS,
            sprintf('User "%s" (%s) logged in successfully', $user['username'], $user['role']),
            (int) $user['id'],
            $ip,
            $ua,
            null,
            false
        );

        return [
            'success' => true,
            'message' => 'Login berhasil.',
            'user' => $user,
        ];
    }

    /**
     * Register a standard user account (when enabled) or create user by admin.
     *
     * @param array<string, string> $data
     * @return array{success: bool, message: string, user_id?: int}
     */
    public function register(
        array $data,
        string $role = 'user',
        ?int $actorUserId = null,
        string $activityType = ActivityLogger::TYPE_REGISTER
    ): array {
        $username = trim((string) ($data['username'] ?? ''));
        $email = strtolower(trim((string) ($data['email'] ?? '')));
        $fullName = trim((string) ($data['full_name'] ?? ''));
        $password = (string) ($data['password'] ?? '');
        $confirmPassword = (string) ($data['confirm_password'] ?? $password);

        if (!preg_match('/^[a-zA-Z0-9_.-]{3,50}$/', $username)) {
            return ['success' => false, 'message' => 'Username harus 3-50 karakter (huruf, angka, _, ., -).'];
        }
        if (!filter_var($email, FILTER_VALIDATE_EMAIL) || strlen($email) > 120) {
            return ['success' => false, 'message' => 'Alamat email tidak valid.'];
        }
        if (mb_strlen($fullName) < 2 || mb_strlen($fullName) > 100) {
            return ['success' => false, 'message' => 'Nama lengkap harus 2-100 karakter.'];
        }
        if ($password !== $confirmPassword) {
            return ['success' => false, 'message' => 'Konfirmasi password tidak cocok.'];
        }
        if (!$this->isStrongPassword($password)) {
            return ['success' => false, 'message' => 'Password minimal 8 karakter dan mengandung huruf besar, huruf kecil, serta angka.'];
        }
        if (!in_array($role, ['admin', 'user'], true)) {
            return ['success' => false, 'message' => 'Role pengguna tidak valid.'];
        }

        // Check uniqueness
        $check = $this->pdo->prepare('SELECT id FROM users WHERE username = :u OR email = :e LIMIT 1');
        $check->execute([':u' => $username, ':e' => $email]);
        if ($check->fetch()) {
            return ['success' => false, 'message' => 'Username atau email sudah terdaftar.'];
        }

        $passwordHash = password_hash($password, PASSWORD_DEFAULT);
        $now = date('Y-m-d H:i:s');

        $stmt = $this->pdo->prepare(
            'INSERT INTO users (username, email, full_name, password_hash, role, status, created_at, updated_at)
             VALUES (:username, :email, :full_name, :password_hash, :role, :status, :created_at, :updated_at)'
        );
        $stmt->execute([
            ':username' => $username,
            ':email' => $email,
            ':full_name' => $fullName,
            ':password_hash' => $passwordHash,
            ':role' => $role,
            ':status' => 'active',
            ':created_at' => $now,
            ':updated_at' => $now,
        ]);

        $newUserId = (int) $this->pdo->lastInsertId();
        $logUserId = $actorUserId ?? $newUserId;

        $desc = $actorUserId !== null
            ? sprintf('Created user "%s" (ID #%d) with role "%s"', $username, $newUserId, $role)
            : sprintf('Registered new account "%s" (ID #%d) with role "%s"', $username, $newUserId, $role);

        $this->logger->log($activityType, $desc, $logUserId, null, null, null, false);

        return [
            'success' => true,
            'message' => 'Akun berhasil dibuat.',
            'user_id' => $newUserId,
        ];
    }

    /**
     * Create the very first Administrator safely when no admin exists yet.
     *
     * @param array<string, string> $data
     * @return array{success: bool, message: string, user_id?: int}
     */
    public function createInitialAdmin(array $data): array
    {
        if ($this->hasAnyAdmin()) {
            return ['success' => false, 'message' => 'Administrator awal sudah dikonfigurasi.'];
        }

        return $this->register($data, 'admin', null, ActivityLogger::TYPE_REGISTER);
    }

    /**
     * Change password for an authenticated user.
     *
     * @return array{success: bool, message: string}
     */
    public function changePassword(int $userId, string $currentPassword, string $newPassword, string $confirmPassword): array
    {
        if ($newPassword !== $confirmPassword) {
            return ['success' => false, 'message' => 'Konfirmasi password baru tidak cocok.'];
        }
        if (!$this->isStrongPassword($newPassword)) {
            return ['success' => false, 'message' => 'Password baru minimal 8 karakter dengan huruf besar, huruf kecil, dan angka.'];
        }

        $stmt = $this->pdo->prepare("SELECT id, username, password_hash FROM users WHERE id = :id AND status = 'active' LIMIT 1");
        $stmt->execute([':id' => $userId]);
        $user = $stmt->fetch();

        if (!$user || !password_verify($currentPassword, (string) $user['password_hash'])) {
            return ['success' => false, 'message' => 'Password saat ini tidak sesuai.'];
        }

        $newHash = password_hash($newPassword, PASSWORD_DEFAULT);
        $upd = $this->pdo->prepare('UPDATE users SET password_hash = :hash WHERE id = :id');
        $upd->execute([':hash' => $newHash, ':id' => $userId]);

        $this->logger->log(
            ActivityLogger::TYPE_PASSWORD_CHANGE,
            sprintf('User "%s" changed their account password', $user['username']),
            $userId,
            null,
            null,
            null,
            false
        );

        return ['success' => true, 'message' => 'Password berhasil diperbarui.'];
    }

    /**
     * Logout current authenticated user cleanly.
     */
    public function logout(): void
    {
        if (PHP_SAPI !== 'cli') {
            initSecureSession();
        }

        if (isset($_SESSION['user_id'])) {
            $uid = (int) $_SESSION['user_id'];
            $uname = (string) ($_SESSION['username'] ?? 'unknown');
            $this->logger->log(
                ActivityLogger::TYPE_LOGOUT,
                sprintf('User "%s" logged out', $uname),
                $uid,
                null,
                null,
                null,
                false
            );
        }

        if (PHP_SAPI !== 'cli') {
            $_SESSION = [];
            if (ini_get('session.use_cookies')) {
                $params = session_get_cookie_params();
                setcookie(
                    session_name(),
                    '',
                    time() - 42000,
                    $params['path'],
                    $params['domain'],
                    $params['secure'],
                    $params['httponly']
                );
            }
            session_destroy();
        }
    }

    /**
     * @return array<string, mixed>|null
     */
    public function currentUser(): ?array
    {
        if (empty($_SESSION['user_id'])) {
            return null;
        }

        $stmt = $this->pdo->prepare(
            "SELECT id, username, email, full_name, role, status, last_login_at, created_at
             FROM users
             WHERE id = :id AND status = 'active'
             LIMIT 1"
        );
        $stmt->execute([':id' => (int) $_SESSION['user_id']]);
        $user = $stmt->fetch();

        if (!$user) {
            return null;
        }

        // Sync role in session in case an admin changed it
        $_SESSION['role'] = $user['role'];
        $_SESSION['username'] = $user['username'];
        $_SESSION['full_name'] = $user['full_name'];

        return $user;
    }

    public function isAuthenticated(): bool
    {
        return $this->currentUser() !== null;
    }

    public function isAdmin(): bool
    {
        $user = $this->currentUser();
        return $user !== null && $user['role'] === 'admin';
    }

    private function recordAttempt(string $identifier, string $ipAddress, bool $wasSuccessful): void
    {
        $stmt = $this->pdo->prepare(
            'INSERT INTO login_attempts (identifier, ip_address, attempted_at, was_successful)
             VALUES (:identifier, :ip, :attempted_at, :was_successful)'
        );
        $stmt->execute([
            ':identifier' => strtolower(trim($identifier)),
            ':ip' => $ipAddress,
            ':attempted_at' => date('Y-m-d H:i:s'),
            ':was_successful' => $wasSuccessful ? 1 : 0,
        ]);
    }

    public function isStrongPassword(string $password): bool
    {
        return strlen($password) >= 8
            && preg_match('/[A-Z]/', $password)
            && preg_match('/[a-z]/', $password)
            && preg_match('/[0-9]/', $password);
    }
}
