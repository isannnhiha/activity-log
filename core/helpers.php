<?php
declare(strict_types=1);

/**
 * Shared Application Helpers
 */

if (!function_exists('e')) {
    /**
     * Escape output safely for HTML context (XSS prevention).
     */
    function e(mixed $value): string
    {
        return htmlspecialchars((string) ($value ?? ''), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }
}

if (!function_exists('url')) {
    /**
     * Build an application URL relative to BASE_URL.
     */
    function url(string $path = ''): string
    {
        $base = defined('BASE_URL') ? BASE_URL : '';
        $cleanPath = ltrim($path, '/');
        if ($cleanPath === '') {
            return $base === '' ? '/' : $base . '/';
        }
        return ($base === '' ? '' : $base) . '/' . $cleanPath;
    }
}

if (!function_exists('redirect')) {
    function redirect(string $path): never
    {
        $target = str_starts_with($path, 'http://') || str_starts_with($path, 'https://') || str_starts_with($path, '/')
            ? $path
            : url($path);
        header('Location: ' . $target);
        exit;
    }
}

if (!function_exists('setSecurityHeaders')) {
    function setSecurityHeaders(): void
    {
        if (PHP_SAPI === 'cli' || headers_sent()) {
            return;
        }
        header('X-Content-Type-Options: nosniff');
        header('X-Frame-Options: SAMEORIGIN');
        header('Referrer-Policy: strict-origin-when-cross-origin');
        header('X-XSS-Protection: 1; mode=block');
        header("Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://fonts.googleapis.com; font-src 'self' https://cdn.jsdelivr.net https://fonts.gstatic.com data:; img-src 'self' data:; connect-src 'self'; frame-ancestors 'self';");
    }
}

if (!function_exists('initSecureSession')) {
    function initSecureSession(): void
    {
        if (PHP_SAPI === 'cli') {
            return;
        }

        if (session_status() === PHP_SESSION_NONE) {
            $isHttps = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
                || ((int) ($_SERVER['SERVER_PORT'] ?? 80) === 443);

            ini_set('session.use_strict_mode', '1');
            ini_set('session.use_only_cookies', '1');
            ini_set('session.cookie_httponly', '1');

            session_name('SAL_SESSION');
            session_set_cookie_params([
                'lifetime' => 0,
                'path' => defined('BASE_URL') && BASE_URL !== '' ? BASE_URL . '/' : '/',
                'domain' => '',
                'secure' => $isHttps,
                'httponly' => true,
                'samesite' => 'Lax',
            ]);

            session_start();
        }

        // Enforce session idle timeout
        $lifetime = (int) env('SESSION_LIFETIME', 1800);
        if (isset($_SESSION['user_id'], $_SESSION['last_activity'])) {
            if ((time() - (int) $_SESSION['last_activity']) > $lifetime) {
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
                session_start();
                setFlash('warning', 'Sesi Anda telah berakhir karena tidak aktif. Silakan login kembali.');
            } else {
                $_SESSION['last_activity'] = time();
            }
        }
    }
}

if (!function_exists('csrfToken')) {
    function csrfToken(): string
    {
        if (session_status() !== PHP_SESSION_ACTIVE && PHP_SAPI !== 'cli') {
            initSecureSession();
        }
        if (empty($_SESSION['_csrf_token'])) {
            $_SESSION['_csrf_token'] = bin2hex(random_bytes(32));
        }
        return (string) $_SESSION['_csrf_token'];
    }
}

if (!function_exists('csrfField')) {
    function csrfField(): string
    {
        return '<input type="hidden" name="csrf_token" value="' . e(csrfToken()) . '">';
    }
}

if (!function_exists('verifyCsrfToken')) {
    function verifyCsrfToken(?string $token): bool
    {
        if (!is_string($token) || $token === '' || empty($_SESSION['_csrf_token'])) {
            return false;
        }
        return hash_equals((string) $_SESSION['_csrf_token'], $token);
    }
}

if (!function_exists('requireCsrf')) {
    function requireCsrf(): void
    {
        $token = $_POST['csrf_token'] ?? $_SERVER['HTTP_X_CSRF_TOKEN'] ?? null;
        if (!verifyCsrfToken(is_string($token) ? $token : null)) {
            http_response_code(403);
            die('Invalid or expired CSRF security token. Please refresh the page and try again.');
        }
    }
}

if (!function_exists('setFlash')) {
    function setFlash(string $type, string $message): void
    {
        if (!isset($_SESSION['_flashes']) || !is_array($_SESSION['_flashes'])) {
            $_SESSION['_flashes'] = [];
        }
        $_SESSION['_flashes'][] = [
            'type' => $type,
            'message' => $message,
        ];
    }
}

if (!function_exists('getFlashes')) {
    /**
     * @return array<int, array{type: string, message: string}>
     */
    function getFlashes(): array
    {
        $flashes = $_SESSION['_flashes'] ?? [];
        unset($_SESSION['_flashes']);
        return is_array($flashes) ? $flashes : [];
    }
}

if (!function_exists('getClientIp')) {
    function getClientIp(): string
    {
        $ip = $_SERVER['REMOTE_ADDR'] ?? '127.0.0.1';
        return filter_var($ip, FILTER_VALIDATE_IP) ? $ip : '0.0.0.0';
    }
}

if (!function_exists('getUserAgent')) {
    function getUserAgent(): string
    {
        $ua = trim((string) ($_SERVER['HTTP_USER_AGENT'] ?? 'CLI/Unknown'));
        return $ua !== '' ? mb_substr($ua, 0, 512, 'UTF-8') : 'Unknown';
    }
}

if (!function_exists('sanitizeLogDescription')) {
    /**
     * Prevent accidental leakage of sensitive credentials in log descriptions.
     */
    function sanitizeLogDescription(string $description): string
    {
        $patterns = [
            '/(password|passwd|pwd|secret|token|otp|pin|api_key|hmac_secret)\s*[:=]\s*\S+/i' => '$1=[REDACTED]',
        ];
        foreach ($patterns as $pattern => $replacement) {
            $description = (string) preg_replace($pattern, $replacement, $description);
        }
        return trim($description);
    }
}

if (!function_exists('logActivity')) {
    /**
     * Centralized activity logging function required across all modules.
     *
     * @return array<string, mixed>
     */
    function logActivity(
        string $activityType,
        string $description,
        ?int $userId = null,
        ?PDO $pdo = null,
        bool $useSessionUser = true
    ): array {
        require_once __DIR__ . '/ActivityLogger.php';
        $logger = new ActivityLogger($pdo);
        return $logger->log($activityType, $description, $userId, null, null, null, $useSessionUser);
    }
}

if (!function_exists('shortHash')) {
    function shortHash(?string $hash, int $prefix = 10, int $suffix = 8): string
    {
        if ($hash === null || $hash === '') {
            return '-';
        }
        if (strlen($hash) <= ($prefix + $suffix + 3)) {
            return $hash;
        }
        return substr($hash, 0, $prefix) . '...' . substr($hash, -$suffix);
    }
}

if (!function_exists('formatDateTime')) {
    function formatDateTime(?string $dt): string
    {
        if ($dt === null || $dt === '') {
            return '-';
        }
        $ts = strtotime($dt);
        return $ts === false ? $dt : date('d M Y H:i:s', $ts);
    }
}
