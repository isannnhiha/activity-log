<?php
declare(strict_types=1);

/**
 * Cryptographic Hash Engine
 *
 * Implements deterministic canonical JSON serialization, SHA-256 hash chaining,
 * constant-time hash comparison via hash_equals(), and HMAC-SHA-256 signing.
 *
 * Formula: H(n) = SHA256(CanonicalData(n) . H(n-1))
 */
class HashEngine
{
    /**
     * Return the documented Genesis Hash for the first log in the chain.
     */
    public static function getGenesisHash(): string
    {
        return defined('GENESIS_HASH')
            ? GENESIS_HASH
            : '0000000000000000000000000000000000000000000000000000000000000000';
    }

    /**
     * Normalize activity log fields into a strict canonical array
     * with a fixed field order. Never includes current_hash.
     *
     * @param array<string, mixed> $row
     * @return array<string, int|string|null>
     */
    public static function buildCanonicalData(array $row): array
    {
        $userId = $row['user_id'] ?? null;
        if ($userId === '' || $userId === false) {
            $userId = null;
        } elseif ($userId !== null) {
            $userId = (int) $userId;
        }

        return [
            'id' => (int) ($row['id'] ?? 0),
            'chain_seq' => (int) ($row['chain_seq'] ?? 0),
            'user_id' => $userId,
            'activity_type' => (string) ($row['activity_type'] ?? ''),
            'description' => (string) ($row['description'] ?? ''),
            'ip_address' => (string) ($row['ip_address'] ?? ''),
            'user_agent' => (string) ($row['user_agent'] ?? ''),
            'created_at' => (string) ($row['created_at'] ?? ''),
            'previous_hash' => strtolower((string) ($row['previous_hash'] ?? '')),
        ];
    }

    /**
     * Serialize canonical data deterministically to JSON.
     *
     * @param array<string, mixed> $data
     */
    public static function serializeCanonical(array $data): string
    {
        return json_encode(
            $data,
            JSON_UNESCAPED_SLASHES |
            JSON_UNESCAPED_UNICODE |
            JSON_THROW_ON_ERROR
        );
    }

    /**
     * Generate SHA-256 hash: H(n) = SHA256(CanonicalJSON(data) . previousHash)
     *
     * @param array<string, mixed> $data
     */
    public static function generateHash(array $data, string $previousHash): string
    {
        $canonical = self::buildCanonicalData($data);
        $payload = self::serializeCanonical($canonical);

        return hash('sha256', $payload . strtolower($previousHash));
    }

    /**
     * Generate raw SHA-256 hash from an already-ordered array without log-specific coercions.
     *
     * @param array<string, mixed> $data
     */
    public static function generateRawPayloadHash(array $data, string $previousHash): string
    {
        $payload = self::serializeCanonical($data);
        return hash('sha256', $payload . $previousHash);
    }

    /**
     * Safely compare a stored hash against a freshly computed hash in constant time.
     *
     * @param array<string, mixed> $data
     */
    public static function verifyHash(array $data, string $previousHash, string $storedHash): bool
    {
        if (!self::isValidSha256Format($storedHash)) {
            return false;
        }

        $computed = self::generateHash($data, $previousHash);
        return hash_equals(strtolower($storedHash), $computed);
    }

    /**
     * Constant-time comparison between two hash strings.
     */
    public static function equals(string $knownHash, string $userHash): bool
    {
        return hash_equals(strtolower($knownHash), strtolower($userHash));
    }

    /**
     * Validate that a string is a 64-character hexadecimal SHA-256 digest.
     */
    public static function isValidSha256Format(string $hash): bool
    {
        return (bool) preg_match('/^[a-f0-9]{64}$/i', $hash);
    }

    /**
     * Generate an HMAC-SHA-256 signature for checkpoint data.
     *
     * @param array<string, mixed> $checkpointData
     */
    public static function generateHmac(array $checkpointData, string $secretKey): string
    {
        if (strlen($secretKey) < 32) {
            throw new InvalidArgumentException('HMAC secret key must be at least 32 characters long.');
        }

        $payload = self::serializeCanonical($checkpointData);
        return hash_hmac('sha256', $payload, $secretKey);
    }

    /**
     * Verify an HMAC-SHA-256 signature in constant time.
     *
     * @param array<string, mixed> $checkpointData
     */
    public static function verifyHmac(array $checkpointData, string $secretKey, string $storedSignature): bool
    {
        if (!self::isValidSha256Format($storedSignature) || strlen($secretKey) < 32) {
            return false;
        }

        $expected = self::generateHmac($checkpointData, $secretKey);
        return hash_equals(strtolower($storedSignature), $expected);
    }
}
