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

/**
 * Read/write access to tl_secsuite_snapshot: the latest cached result of each
 * expensive audit step, one row per (kind, scope). Every method fails safe — a
 * missing table or a read error yields null / no-op, never an exception that
 * could break a dashboard load or a scan.
 */
final class SnapshotRepository
{
    private const TABLE = 'tl_secsuite_snapshot';

    private ?bool $available = null;

    public function __construct(
        private readonly Connection $connection,
        private readonly Clock $clock,
        private readonly ?LoggerInterface $logger = null,
    ) {
    }

    public function latest(string $kind, string $scope = ''): ?SnapshotRecord
    {
        if (!$this->isAvailable()) {
            return null;
        }

        try {
            $row = $this->connection->fetchAssociative(
                'SELECT * FROM '.self::TABLE.' WHERE kind = :kind AND scope = :scope',
                ['kind' => $kind, 'scope' => $scope],
            );
        } catch (\Throwable $e) {
            $this->fail('latest', $e);

            return null;
        }

        return false === $row ? null : SnapshotRecord::fromRow($row);
    }

    /**
     * @return list<SnapshotRecord>
     */
    public function allOfKind(string $kind): array
    {
        if (!$this->isAvailable()) {
            return [];
        }

        try {
            $rows = $this->connection->fetchAllAssociative(
                'SELECT * FROM '.self::TABLE.' WHERE kind = :kind ORDER BY scope',
                ['kind' => $kind],
            );
        } catch (\Throwable $e) {
            $this->fail('allOfKind', $e);

            return [];
        }

        return array_map(SnapshotRecord::fromRow(...), $rows);
    }

    /**
     * @param array<string, mixed> $payload
     */
    public function store(string $kind, string $scope, string $status, string $summary, array $payload): void
    {
        if (!$this->isAvailable()) {
            return;
        }

        $now = $this->clock->now()->getTimestamp();
        $data = [
            'tstamp' => $now,
            'capturedAt' => $now,
            'status' => mb_substr($status, 0, 24),
            'summary' => mb_substr($summary, 0, 255),
            'payload' => json_encode($payload, JSON_UNESCAPED_SLASHES) ?: '{}',
        ];

        try {
            $existing = $this->connection->fetchOne(
                'SELECT id FROM '.self::TABLE.' WHERE kind = :kind AND scope = :scope',
                ['kind' => $kind, 'scope' => $scope],
            );

            if (false !== $existing) {
                $this->connection->update(self::TABLE, $data, ['id' => (int) $existing]);

                return;
            }

            $this->connection->insert(self::TABLE, ['kind' => $kind, 'scope' => $scope] + $data);
        } catch (\Throwable $e) {
            $this->fail('store', $e);
        }
    }

    public function delete(string $kind, string $scope = ''): void
    {
        if (!$this->isAvailable()) {
            return;
        }

        try {
            $this->connection->delete(self::TABLE, ['kind' => $kind, 'scope' => $scope]);
        } catch (\Throwable $e) {
            $this->fail('delete', $e);
        }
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
        $this->logger?->warning('Security Suite snapshot store operation failed.', [
            'operation' => $operation,
            'message' => $e->getMessage(),
        ]);
    }
}
