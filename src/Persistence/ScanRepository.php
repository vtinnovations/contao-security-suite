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

namespace Vtinnovations\ContaoSecuritySuite\Persistence;

use Doctrine\DBAL\Connection;
use Psr\Log\LoggerInterface;
use Vtinnovations\ContaoSecuritySuite\Clock\Clock;
use Vtinnovations\ContaoSecuritySuite\Enum\ScanTrigger;

/**
 * Read/write access to persisted scan runs (tl_secsuite_scan).
 *
 * Writes (used only inside an explicit scan) surface their errors to the scan
 * runner. Reads (used on dashboard load) fail safe and return null / empty.
 */
final class ScanRepository
{
    private const TABLE = 'tl_secsuite_scan';

    private ?bool $available = null;

    public function __construct(
        private readonly Connection $connection,
        private readonly Clock $clock,
        private readonly ?LoggerInterface $logger = null,
    ) {
    }

    public function open(ScanTrigger $trigger): int
    {
        $now = $this->clock->now()->getTimestamp();

        $this->connection->insert(self::TABLE, [
            'tstamp' => $now,
            'startedAt' => $now,
            'completedAt' => null,
            'status' => 'running',
            'triggeredBy' => $trigger->value,
        ]);

        return (int) $this->connection->lastInsertId();
    }

    /**
     * @param array{info: int, low: int, medium: int, high: int, critical: int} $counts
     * @param array<string, int|null>                                           $categoryScores
     */
    public function complete(int $id, ?int $score, int $totalChecks, int $passedChecks, int $erroredChecks, array $counts, int $durationMs, array $categoryScores = []): void
    {
        $now = $this->clock->now()->getTimestamp();

        $this->connection->update(self::TABLE, [
            'tstamp' => $now,
            'completedAt' => $now,
            'status' => 'completed',
            'score' => $score,
            'durationMs' => $durationMs,
            'totalChecks' => $totalChecks,
            'passedChecks' => $passedChecks,
            'erroredChecks' => $erroredChecks,
            'countInfo' => $counts['info'],
            'countLow' => $counts['low'],
            'countMedium' => $counts['medium'],
            'countHigh' => $counts['high'],
            'countCritical' => $counts['critical'],
            'categoryScores' => [] === $categoryScores ? null : json_encode($categoryScores, JSON_UNESCAPED_SLASHES),
        ], ['id' => $id]);
    }

    public function markFailed(int $id): void
    {
        try {
            $this->connection->update(self::TABLE, [
                'tstamp' => $this->clock->now()->getTimestamp(),
                'status' => 'failed',
            ], ['id' => $id]);
        } catch (\Throwable $e) {
            $this->logger?->error('Security Suite could not mark a scan as failed.', ['scan' => $id, 'message' => $e->getMessage()]);
        }
    }

    public function latestCompleted(): ?ScanRecord
    {
        return $this->fetchOneScan("status = 'completed'", 'startedAt DESC', 0);
    }

    public function previousCompleted(): ?ScanRecord
    {
        return $this->fetchOneScan("status = 'completed'", 'startedAt DESC', 1);
    }

    public function find(int $id): ?ScanRecord
    {
        if (!$this->isAvailable() || $id <= 0) {
            return null;
        }

        try {
            $row = $this->connection->fetchAssociative('SELECT * FROM '.self::TABLE.' WHERE id = :id', ['id' => $id]);
        } catch (\Throwable $e) {
            $this->fail('find', $e);

            return null;
        }

        return false === $row ? null : ScanRecord::fromRow($row);
    }

    /**
     * Completed scans, newest first, for the Reports "pick a scan" selector.
     *
     * @return list<ScanRecord>
     */
    public function recentCompleted(int $limit = 30): array
    {
        if (!$this->isAvailable()) {
            return [];
        }

        try {
            $rows = $this->connection->fetchAllAssociative(
                'SELECT * FROM '.self::TABLE." WHERE status = 'completed' ORDER BY startedAt DESC LIMIT ".max(1, min($limit, 200)),
            );
        } catch (\Throwable $e) {
            $this->fail('recentCompleted', $e);

            return [];
        }

        return array_map(ScanRecord::fromRow(...), $rows);
    }

    /**
     * Delete completed/failed scan rows older than the cutoff. Running scans are
     * never touched. Used by the retention service.
     */
    public function purgeOlderThan(\DateTimeImmutable $cutoff): int
    {
        if (!$this->isAvailable()) {
            return 0;
        }

        try {
            return (int) $this->connection->executeStatement(
                'DELETE FROM '.self::TABLE." WHERE status <> 'running' AND startedAt < :cutoff",
                ['cutoff' => $cutoff->getTimestamp()],
            );
        } catch (\Throwable $e) {
            $this->fail('purgeOlderThan', $e);

            return 0;
        }
    }

    public function countCompleted(): int
    {
        if (!$this->isAvailable()) {
            return 0;
        }

        try {
            return (int) $this->connection->fetchOne('SELECT COUNT(*) FROM '.self::TABLE." WHERE status = 'completed'");
        } catch (\Throwable $e) {
            $this->fail('countCompleted', $e);

            return 0;
        }
    }

    /**
     * Completed scans that produced a score, oldest first.
     *
     * @return list<array{at: \DateTimeImmutable, score: int}>
     */
    public function scoreHistory(int $limit = 30): array
    {
        if (!$this->isAvailable()) {
            return [];
        }

        try {
            $rows = $this->connection->fetchAllAssociative(
                'SELECT startedAt, score FROM '.self::TABLE
                ." WHERE status = 'completed' AND score IS NOT NULL ORDER BY startedAt DESC LIMIT ".max(1, $limit),
            );
        } catch (\Throwable $e) {
            $this->fail('scoreHistory', $e);

            return [];
        }

        $rows = array_reverse($rows);

        return array_map(static fn (array $r): array => [
            'at' => (new \DateTimeImmutable())->setTimestamp((int) $r['startedAt']),
            'score' => (int) $r['score'],
        ], $rows);
    }

    private function fetchOneScan(string $where, string $order, int $offset): ?ScanRecord
    {
        if (!$this->isAvailable()) {
            return null;
        }

        try {
            $row = $this->connection->fetchAssociative(
                'SELECT * FROM '.self::TABLE.' WHERE '.$where.' ORDER BY '.$order.' LIMIT 1 OFFSET '.$offset,
            );
        } catch (\Throwable $e) {
            $this->fail('fetchOneScan', $e);

            return null;
        }

        return false === $row ? null : ScanRecord::fromRow($row);
    }

    public function isAvailable(): bool
    {
        if (null !== $this->available) {
            return $this->available;
        }

        try {
            return $this->available = $this->connection->createSchemaManager()->tablesExist([self::TABLE]);
        } catch (\Throwable) {
            return $this->available = false;
        }
    }

    private function fail(string $operation, \Throwable $e): void
    {
        $this->logger?->warning('Security Suite scan store read failed.', [
            'operation' => $operation,
            'message' => $e->getMessage(),
        ]);
    }
}
