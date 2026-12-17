<?php
declare(strict_types=1);

/**
 * Application Configuration & Environment Loader
 *
 * Loads environment variables without storing secrets in source code.
 * Priority order:
 * 1. OS / Web Server environment variables (getenv / $_ENV / $_SERVER)
 * 2. External environment file outside document root (APP_ENV_FILE or standard secrets path)
 * 3. Local .env file in project root (development fallback, gitignored & .htaccess blocked)
 */

if (!defined('APP_ROOT')) {
    define('APP_ROOT', dirname(__DIR__));
}

if (!defined('GENESIS_HASH')) {
    define('GENESIS_HASH', '0000000000000000000000000000000000000000000000000000000000000000');
}

if (!function_exists('loadEnvFile')) {
    /**
     * Parse a simple KEY=VALUE .env file without overriding existing environment variables.
     */
    function loadEnvFile(string $path, string $sourceLabel): bool
    {
        if (!is_file($path) || !is_readable($path)) {
            return false;
        }

        $lines = file($path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        if ($lines === false) {
            return false;
        }

        if (!isset($GLOBALS['_APP_ENV_SOURCES'])) {
            $GLOBALS['_APP_ENV_SOURCES'] = [];
        }

        foreach ($lines as $line) {
            $trimmed = trim($line);
            if ($trimmed === '' || str_starts_with($trimmed, '#')) {
                continue;
            }
            $pos = strpos($trimmed, '=');
            if ($pos === false) {
                continue;
            }

            $key = trim(substr($trimmed, 0, $pos));
            $val = trim(substr($trimmed, $pos + 1));

            if ($key === '') {
                continue;
            }

            // Strip matching surrounding quotes
            if (strlen($val) >= 2) {
                $first = $val[0];
                $last = $val[strlen($val) - 1];
                if (($first === '"' && $last === '"') || ($first === "'" && $last === "'")) {
                    $val = substr($val, 1, -1);
                }
            }

            $existing = getenv($key);
            if ($existing !== false && $existing !== '') {
                if (!isset($GLOBALS['_APP_ENV_SOURCES'][$key])) {
                    $GLOBALS['_APP_ENV_SOURCES'][$key] = 'system_env';
                }
                continue;
            }

            if (isset($_ENV[$key]) && $_ENV[$key] !== '') {
                if (!isset($GLOBALS['_APP_ENV_SOURCES'][$key])) {
                    $GLOBALS['_APP_ENV_SOURCES'][$key] = 'system_env';
                }
                continue;
            }

            $_ENV[$key] = $val;
            $_SERVER[$key] = $val;
            putenv($key . '=' . $val);
            $GLOBALS['_APP_ENV_SOURCES'][$key] = $sourceLabel;
        }

        return true;
    }
}

if (!function_exists('env')) {
    function env(string $key, mixed $default = null): mixed
    {
        $value = $_ENV[$key] ?? $_SERVER[$key] ?? getenv($key);
        if ($value === false || $value === null || $value === '') {
            return $default;
        }
        return $value;
    }
}

if (!function_exists('envSource')) {
    function envSource(string $key): string
    {
        if (isset($GLOBALS['_APP_ENV_SOURCES'][$key])) {
            return (string) $GLOBALS['_APP_ENV_SOURCES'][$key];
        }
        $val = env($key);
        return $val !== null ? 'system_env' : 'missing';
    }
}

// 1. Check explicit external env file path from server/OS env
$explicitExternalEnv = getenv('APP_ENV_FILE') ?: ($_ENV['APP_ENV_FILE'] ?? '');
if (is_string($explicitExternalEnv) && $explicitExternalEnv !== '') {
    loadEnvFile($explicitExternalEnv, 'external_file');
}

// 2. Check standard external secret paths outside document root
$externalCandidates = [
    dirname(APP_ROOT, 2) . DIRECTORY_SEPARATOR . 'secrets' . DIRECTORY_SEPARATOR . 'secure_activity_log.env',
    dirname(APP_ROOT, 3) . DIRECTORY_SEPARATOR . 'secrets' . DIRECTORY_SEPARATOR . 'secure_activity_log.env',
];
foreach ($externalCandidates as $candidate) {
    loadEnvFile($candidate, 'external_file');
}

// 3. Fallback to local .env inside project root (protected by .htaccess and .gitignore)
loadEnvFile(APP_ROOT . DIRECTORY_SEPARATOR . '.env', 'local_env');

// Configure timezone & error visibility
$timezone = (string) env('APP_TIMEZONE', 'Asia/Jakarta');
date_default_timezone_set($timezone);

$appDebug = filter_var(env('APP_DEBUG', 'false'), FILTER_VALIDATE_BOOLEAN);
if ($appDebug) {
    ini_set('display_errors', '1');
    error_reporting(E_ALL);
} else {
    ini_set('display_errors', '0');
    error_reporting(E_ALL & ~E_DEPRECATED & ~E_STRICT);
}

// Detect Base URL dynamically
if (!defined('BASE_URL')) {
    $configuredBase = (string) env('APP_BASE_URL', '');
    if ($configuredBase !== '') {
        define('BASE_URL', rtrim($configuredBase, '/'));
    } elseif (PHP_SAPI === 'cli') {
        define('BASE_URL', '');
    } else {
        $docRoot = realpath($_SERVER['DOCUMENT_ROOT'] ?? '');
        $appRootReal = realpath(APP_ROOT);
        $base = '';
        if ($docRoot !== false && $appRootReal !== false) {
            $docNorm = rtrim(str_replace('\\', '/', $docRoot), '/');
            $appNorm = rtrim(str_replace('\\', '/', $appRootReal), '/');
            if (stripos($appNorm, $docNorm) === 0) {
                $base = substr($appNorm, strlen($docNorm));
            }
        }
        define('BASE_URL', $base === '' ? '' : '/' . ltrim($base, '/'));
    }
}

return [
    'name' => (string) env('APP_NAME', 'SECURE ACTIVITY LOG'),
    'tagline' => (string) env('APP_TAGLINE', 'Integrity Monitoring Through Cryptographic Hash Chaining'),
    'env' => (string) env('APP_ENV', 'development'),
    'debug' => $appDebug,
    'timezone' => $timezone,
    'genesis_hash' => GENESIS_HASH,
    'session_lifetime' => (int) env('SESSION_LIFETIME', 1800),
    'max_login_attempts' => (int) env('MAX_LOGIN_ATTEMPTS', 5),
    'login_lockout_seconds' => (int) env('LOGIN_LOCKOUT_SECONDS', 900),
    'allow_public_registration' => filter_var(env('ALLOW_PUBLIC_REGISTRATION', 'false'), FILTER_VALIDATE_BOOLEAN),
    'checkpoint_backup_dir' => (string) env('CHECKPOINT_BACKUP_DIR', ''),
];
