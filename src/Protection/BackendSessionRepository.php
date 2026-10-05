<?php

/*
 * Contao Security Suite
 *
 * Package: vtinnovations/contao-security-suite
 * Copyright: V&T Innovations Team
 * Licence: proprietary
 * Website: https://www.v-t.one
 */

declare(strict_types=1);

namespace Vtinnovations\ContaoSecuritySuite\Protection;

use Doctrine\DBAL\Connection;
use Psr\Log\LoggerInterface;
use Vtinnovations\ContaoSecuritySuite\Clock\Clock;

/** Stores hashed session identity and bounded security metadata, never session contents. */
final class BackendSessionRepository
{
    private const TABLE = 'tl_secsuite_session';
    private ?bool $available = null;

    public function __construct(private readonly Connection $connection, private readonly Clock $clock, private readonly ?LoggerInterface $logger = null)
    {
    }

    public function create(int $userId, string $username, string $sessionHash, string $ip, string $userAgentHash, bool $challengeRequired, bool $challengePassed, int $riskScore, ?string $reason = null): ?BackendSessionRecord
    {
        if (!$this->isAvailable()) {
            return null;
        }
        $now = $this->clock->now()->getTimestamp();
        try {
            $this->connection->insert(self::TABLE, [
                'tstamp' => $now, 'userId' => $userId, 'username' => mb_substr($username, 0, 128),
                'sessionHash' => $sessionHash, 'ip' => $ip, 'loginAt' => $now, 'lastActivityAt' => $now,
                'userAgentHash' => $userAgentHash, 'challengeRequired' => $challengeRequired ? 1 : 0,
                'challengePassed' => $challengePassed ? 1 : 0, 'suspicious' => $riskScore >= 40 ? 1 : 0,
                'riskScore' => max(0, min(100, $riskScore)), 'active' => 1, 'terminatedAt' => null,
                'terminatedBy' => null, 'lastReason' => null !== $reason ? mb_substr($reason, 0, 255) : null,
            ]);

            return $this->findByHash($sessionHash);
        } catch (\Throwable $e) {
            $this->logger?->warning('Security Suite backend session creation failed.', ['message' => $e->getMessage()]);
            return null;
        }
    }

    public function findByHash(string $hash): ?BackendSessionRecord
    {
        if (!$this->isAvailable()) return null;
        try {
            $row = $this->connection->fetchAssociative('SELECT * FROM '.self::TABLE.' WHERE sessionHash = :hash LIMIT 1', ['hash' => $hash]);
            return false === $row ? null : BackendSessionRecord::fromRow($row);
        } catch (\Throwable) { return null; }
    }

    /** @return list<BackendSessionRecord> */
    public function active(int $limit = 100): array
    {
        if (!$this->isAvailable()) return [];
        try {
            $rows = $this->connection->fetchAllAssociative('SELECT * FROM '.self::TABLE.' WHERE active = 1 ORDER BY lastActivityAt DESC LIMIT '.max(1, min(200, $limit)));
            return array_map(BackendSessionRecord::fromRow(...), $rows);
        } catch (\Throwable) { return []; }
    }

    public function countActiveForUser(int $userId): int
    {
        if (!$this->isAvailable()) return 0;
        try { return (int) $this->connection->fetchOne('SELECT COUNT(*) FROM '.self::TABLE.' WHERE userId = :user AND active = 1', ['user' => $userId]); } catch (\Throwable) { return 0; }
    }

    public function touch(string $hash, string $ip, string $fingerprint, int $riskScore, bool $suspicious, ?string $reason): ?BackendSessionRecord
    {
        if (!$this->isAvailable()) return null;
        try {
            $this->connection->update(self::TABLE, [
                'tstamp' => $this->clock->now()->getTimestamp(), 'lastActivityAt' => $this->clock->now()->getTimestamp(),
                'ip' => $ip, 'userAgentHash' => $fingerprint, 'riskScore' => max(0, min(100, $riskScore)),
                'suspicious' => $suspicious ? 1 : 0, 'lastReason' => null !== $reason ? mb_substr($reason, 0, 255) : null,
            ], ['sessionHash' => $hash, 'active' => 1]);
            return $this->findByHash($hash);
        } catch (\Throwable) { return null; }
    }

    public function terminate(int $id, string $actor, ?string $reason = null): bool
    {
        if (!$this->isAvailable()) return false;
        return 1 === $this->connection->update(self::TABLE, [
            'tstamp' => $this->clock->now()->getTimestamp(), 'active' => 0,
            'terminatedAt' => $this->clock->now()->getTimestamp(), 'terminatedBy' => mb_substr($actor, 0, 64),
            'lastReason' => null !== $reason ? mb_substr($reason, 0, 255) : 'Terminated by administrator',
        ], ['id' => $id, 'active' => 1]);
    }

    public function terminateOthers(int $userId, string $currentHash, string $actor): int
    {
        if (!$this->isAvailable()) return 0;
        return $this->connection->executeStatement('UPDATE '.self::TABLE.' SET active = 0, terminatedAt = :now, terminatedBy = :actor, lastReason = :reason, tstamp = :now WHERE userId = :user AND active = 1 AND sessionHash <> :hash', [
            'now' => $this->clock->now()->getTimestamp(), 'actor' => mb_substr($actor, 0, 64), 'reason' => 'All other sessions terminated by administrator', 'user' => $userId, 'hash' => $currentHash,
        ]);
    }

    public function purge(int $olderThan): int
    {
        if (!$this->isAvailable()) return 0;
        return $this->connection->executeStatement('DELETE FROM '.self::TABLE.' WHERE active = 0 AND COALESCE(terminatedAt, lastActivityAt) < :cutoff', ['cutoff' => $olderThan]);
    }

    public function isAvailable(): bool
    {
        if (null !== $this->available) return $this->available;
        try { return $this->available = $this->connection->createSchemaManager()->tablesExist([self::TABLE]); } catch (\Throwable) { return $this->available = false; }
    }
}
