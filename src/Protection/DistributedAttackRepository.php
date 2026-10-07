<?php

declare(strict_types=1);

namespace Vtinnovations\ContaoSecuritySuite\Protection;

use Doctrine\DBAL\Connection;
use Psr\Log\LoggerInterface;

/**
 * Shared, short-lived campaign counters. One row represents one dimension/key
 * per correlation bucket; individual requests are never persisted here.
 */
final class DistributedAttackRepository
{
    private const TABLE = 'tl_secsuite_attack_window';
    private ?bool $available = null;

    public function __construct(private readonly Connection $connection, private readonly ?LoggerInterface $logger = null)
    {
    }

    /** @return array<string,mixed>|null */
    public function observe(string $dimension, string $key, ?string $source, ?string $target, ?string $network, int $now, int $windowSeconds): ?array
    {
        if (!$this->isAvailable()) {
            return null;
        }

        $windowSeconds = max(10, min(3600, $windowSeconds));
        $windowStart = intdiv($now, $windowSeconds) * $windowSeconds;
        $dimension = substr($dimension, 0, 24);
        $key = substr($key, 0, 128);

        try {
            return $this->connection->transactional(function () use ($dimension, $key, $source, $target, $network, $now, $windowStart): array {
                $sql = 'SELECT * FROM '.self::TABLE.' WHERE dimension = :dimension AND campaignKey = :campaignKey AND windowStart = :windowStart LIMIT 1';
                if (!str_contains(strtolower($this->connection->getDatabasePlatform()::class), 'sqlite')) {
                    $sql .= ' FOR UPDATE';
                }
                $row = $this->connection->fetchAssociative($sql, ['dimension' => $dimension, 'campaignKey' => $key, 'windowStart' => $windowStart]);

                $sourceBitmap = BoundedCardinality::add($row['sourceBitmap'] ?? null, $source ?? 'unknown');
                $targetBitmap = BoundedCardinality::add($row['targetBitmap'] ?? null, $target ?? 'unknown');
                $networkBitmap = BoundedCardinality::add($row['networkBitmap'] ?? null, $network ?? 'unknown');

                if (false === $row) {
                    $this->connection->insert(self::TABLE, [
                        'tstamp' => $now, 'windowStart' => $windowStart, 'dimension' => $dimension, 'campaignKey' => $key,
                        'attempts' => 1, 'sourceBitmap' => $sourceBitmap, 'targetBitmap' => $targetBitmap, 'networkBitmap' => $networkBitmap,
                        'firstSeen' => $now, 'lastSeen' => $now, 'escalated' => 0, 'successCount' => 0,
                    ]);
                } else {
                    $this->connection->update(self::TABLE, [
                        'tstamp' => $now, 'attempts' => ((int) $row['attempts']) + 1,
                        'sourceBitmap' => $sourceBitmap, 'targetBitmap' => $targetBitmap, 'networkBitmap' => $networkBitmap,
                        'lastSeen' => $now,
                    ], ['id' => (int) $row['id']]);
                }

                return $this->connection->fetchAssociative('SELECT * FROM '.self::TABLE.' WHERE dimension = :dimension AND campaignKey = :campaignKey AND windowStart = :windowStart LIMIT 1', ['dimension' => $dimension, 'campaignKey' => $key, 'windowStart' => $windowStart]) ?: [];
            });
        } catch (\Throwable $e) {
            // A concurrent first insert can win the unique key after our read.
            // Retry once against the now-existing row so that a burst does not
            // silently lose its observation.
            try {
                $retry = $this->retryExisting($dimension, $key, $source, $target, $network, $now, $windowStart);
                if (null !== $retry) {
                    return $retry;
                }
            } catch (\Throwable) {
                // The aggregation layer is fail-safe; the request itself must continue.
            }
            $this->logger?->warning('Distributed attack aggregation failed; request protection continues.', ['message' => $e->getMessage()]);

            return null;
        }
    }

    /** @return array<string,mixed>|null */
    private function retryExisting(string $dimension, string $key, ?string $source, ?string $target, ?string $network, int $now, int $windowStart): ?array
    {
        return $this->connection->transactional(function () use ($dimension, $key, $source, $target, $network, $now, $windowStart): ?array {
            $sql = 'SELECT * FROM '.self::TABLE.' WHERE dimension = :dimension AND campaignKey = :campaignKey AND windowStart = :windowStart LIMIT 1';
            if (!str_contains(strtolower($this->connection->getDatabasePlatform()::class), 'sqlite')) {
                $sql .= ' FOR UPDATE';
            }
            $row = $this->connection->fetchAssociative($sql, ['dimension' => $dimension, 'campaignKey' => $key, 'windowStart' => $windowStart]);
            if (false === $row) {
                return null;
            }
            $this->connection->update(self::TABLE, [
                'tstamp' => $now, 'attempts' => ((int) $row['attempts']) + 1,
                'sourceBitmap' => BoundedCardinality::add($row['sourceBitmap'] ?? null, $source ?? 'unknown'),
                'targetBitmap' => BoundedCardinality::add($row['targetBitmap'] ?? null, $target ?? 'unknown'),
                'networkBitmap' => BoundedCardinality::add($row['networkBitmap'] ?? null, $network ?? 'unknown'),
                'lastSeen' => $now,
            ], ['id' => (int) $row['id']]);

            return $this->connection->fetchAssociative('SELECT * FROM '.self::TABLE.' WHERE id = :id', ['id' => (int) $row['id']]) ?: null;
        });
    }

    /** @return array<string,mixed>|null */
    public function current(string $dimension, string $key, int $now, int $windowSeconds): ?array
    {
        if (!$this->isAvailable()) {
            return null;
        }
        $from = $now - max(10, min(3600, $windowSeconds));
        try {
            $row = $this->connection->fetchAssociative('SELECT * FROM '.self::TABLE.' WHERE dimension = :dimension AND campaignKey = :campaignKey AND lastSeen >= :from ORDER BY lastSeen DESC LIMIT 1', ['dimension' => $dimension, 'campaignKey' => substr($key, 0, 128), 'from' => $from]);

            return false === $row ? null : $row;
        } catch (\Throwable) {
            return null;
        }
    }

    public function markEscalated(int $id): bool
    {
        try {
            return 1 === $this->connection->executeStatement('UPDATE '.self::TABLE.' SET escalated = 1 WHERE id = :id AND escalated = 0', ['id' => $id]);
        } catch (\Throwable) {
            return false;
        }
    }

    public function recordSuccess(string $dimension, string $key, int $now, int $windowSeconds): bool
    {
        $row = $this->current($dimension, $key, $now, $windowSeconds);
        if (null === $row) {
            return false;
        }
        try {
            $this->connection->executeStatement('UPDATE '.self::TABLE.' SET successCount = successCount + 1, tstamp = :now WHERE id = :id', ['now' => $now, 'id' => (int) $row['id']]);

            return true;
        } catch (\Throwable) {
            return false;
        }
    }

    /** @return list<DistributedAttackCampaign> */
    public function activeCampaigns(int $now, int $windowSeconds, int $limit = 50): array
    {
        if (!$this->isAvailable()) {
            return [];
        }
        try {
            $from = $now - max(10, min(3600, $windowSeconds));
            $rows = $this->connection->fetchAllAssociative('SELECT * FROM '.self::TABLE.' WHERE lastSeen >= :from AND attempts > 0 AND escalated = 1 ORDER BY lastSeen DESC LIMIT '.max(1, min(200, $limit)), ['from' => $from]);

            return array_map(static fn (array $row): DistributedAttackCampaign => new DistributedAttackCampaign(
                type: (string) $row['dimension'], dimension: (string) $row['dimension'], targetCategory: 'account' === $row['dimension'] ? 'account' : (string) $row['campaignKey'],
                attempts: (int) $row['attempts'], distinctSources: BoundedCardinality::count($row['sourceBitmap'] ?? null),
                distinctTargets: BoundedCardinality::count($row['targetBitmap'] ?? null), distinctNetworks: BoundedCardinality::count($row['networkBitmap'] ?? null),
                firstSeen: (int) $row['firstSeen'], lastSeen: (int) $row['lastSeen'], response: (int) $row['escalated'] > 0 ? 'escalated' : 'observing',
            ), $rows);
        } catch (\Throwable) {
            return [];
        }
    }

    public function purgeOlderThan(int $cutoff): int
    {
        if (!$this->isAvailable()) {
            return 0;
        }
        try {
            return $this->connection->executeStatement('DELETE FROM '.self::TABLE.' WHERE lastSeen < :cutoff', ['cutoff' => $cutoff]);
        } catch (\Throwable) {
            return 0;
        }
    }

    public function countRows(): int
    {
        try { return (int) $this->connection->fetchOne('SELECT COUNT(*) FROM '.self::TABLE); } catch (\Throwable) { return 0; }
    }

    public function isAvailable(): bool
    {
        if (null !== $this->available) {
            return $this->available;
        }
        try { return $this->available = $this->connection->createSchemaManager()->tablesExist([self::TABLE]); } catch (\Throwable) { return $this->available = false; }
    }
}
