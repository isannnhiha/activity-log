<?php
declare(strict_types=1);

/**
 * Database Connection Manager (PDO Singleton)
 */
class Database
{
    private static ?PDO $connection = null;

    /**
     * Get the shared PDO connection instance.
     */
    public static function getConnection(): PDO
    {
        if (self::$connection !== null) {
            return self::$connection;
        }

        $config = require dirname(__DIR__) . '/config/database.php';

        $dsn = sprintf(
            'mysql:host=%s;port=%d;dbname=%s;charset=%s',
            $config['host'],
            $config['port'],
            $config['database'],
            $config['charset']
        );

        self::$connection = new PDO(
            $dsn,
            $config['username'],
            $config['password'],
            $config['options']
        );

        return self::$connection;
    }

    /**
     * Override PDO instance (useful for isolated tests or custom connections).
     */
    public static function setConnection(?PDO $pdo): void
    {
        self::$connection = $pdo;
    }

    /**
     * Reset cached connection.
     */
    public static function reset(): void
    {
        self::$connection = null;
    }
}
