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

namespace Vtinnovations\ContaoSecuritySuite\Remediation;

use Doctrine\DBAL\Connection;
use Psr\Log\LoggerInterface;
use Vtinnovations\ContaoSecuritySuite\Clock\Clock;
use Vtinnovations\ContaoSecuritySuite\Enum\RemediationClass;

/**
 * Read/write access to tl_secsuite_remediation — one row per attempt to fix a
 * finding automatically. Writes fail safe (a store problem must never leave the
 * remediation half-applied from the administrator's point of view); reads
 * return [].
 *
 * `payload` holds only the previous Security-Suite-owned configuration for a
 * rollback — never a credential.
 */
final class RemediationHistoryRepository
{
    private const TABLE = 'tl_secsuite_remediation';

    private ?bool $available = null;

    public function __construct(
        private readonly Connection $connection,
        private readonly Clock $clock,
        private readonly ?LoggerInterface $logger = null,
    ) {
    }

    public function begin(int $findingId, string $checkKey, string $handlerKey, RemediationClass $class, string $scope, string $actor): int
    {
        if (!$this->isAvailable()) {
            return 0;
        }

        $now = $this->clock->now()->getTimestamp();

        try {
            $this->connection->insert(self::TABLE, [
                'tstamp' => $now,
                'findingId' => $findingId,
                'checkKey' => mb_substr($checkKey, 0, 96),
                'handlerKey' => mb_substr($handlerKey, 0, 64),
                'remediationClass' => $class->value,
                'scope' => mb_substr($scope, 0, 40),
                'actor' => mb_substr($actor, 0, 64),
                'startedAt' => $now,
                'result' => 'running',
            ]);

            return (int) $this->connection->lastInsertId();
        } catch (\Throwable $e) {
            $this->fail('begin', $e);

            return 0;
        }
    }

    /**
     * @param array<string, mixed> $snapshot never secrets
     */
    public function complete(int $id, string $result, bool $verified, bool $rollbackAvailable, string $summary, array $snapshot = []): void
    {
        if (0 === $id || !$this->isAvailable()) {
            return;
        }

        try {
            $this->connection->update(self::TABLE, [
                'tstamp' => $this->clock->now()->getTimestamp(),
                'completedAt' => $this->clock->now()->getTimestamp(),
                'result' => mb_substr($result, 0, 24),
                'verified' => $verified ? 1 : 0,
                'rollbackAvailable' => $rollbackAvailable ? 1 : 0,
                'summary' => mb_substr($summary, 0, 500),
                'payload' => [] === $snapshot ? null : json_encode($snapshot, JSON_UNESCAPED_SLASHES),
            ], ['id' => $id]);
        } catch (\Throwable $e) {
            $this->fail('complete', $e);
        }
    }

    public function markRolledBack(int $id): void
    {
        if (0 === $id || !$this->isAvailable()) {
            return;
        }

        try {
            $this->connection->update(self::TABLE, [
                'tstamp' => $this->clock->now()->getTimestamp(),
                'rolledBackAt' => $this->clock->now()->getTimestamp(),
                'result' => 'rolled_back',
                'rollbackAvailable' => 0,
            ], ['id' => $id]);
        } catch (\Throwable $e) {
            $this->fail('markRolledBack', $e);
        }
    }

    /**
     * The most recent successful, still-rollbackable remediation for a finding.
     *
     * @return array{id: int, handlerKey: string, snapshot: array<string, mixed>}|null
     */
    public function lastRollbackable(int $findingId): ?array
    {
        if (!$this->isAvailable()) {
            return null;
        }

        try {
            $row = $this->connection->fetchAssociative(
                'SELECT id, handlerKey, payload FROM '.self::TABLE
                ." WHERE findingId = :id AND result IN ('fixed', 'applied_pending', 'verification_failed') AND rollbackAvailable = 1 AND rolledBackAt IS NULL"
                .' ORDER BY id DESC LIMIT 1',
                ['id' => $findingId],
            );
        } catch (\Throwable $e) {
            $this->fail('lastRollbackable', $e);

            return null;
        }

        if (false === $row) {
            return null;
        }

        $decoded = json_decode((string) ($row['payload'] ?? ''), true);

        return [
            'id' => (int) $row['id'],
            'handlerKey' => (string) $row['handlerKey'],
            'snapshot' => \is_array($decoded) ? $decoded : [],
        ];
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function recent(int $limit = 30): array
    {
        if (!$this->isAvailable()) {
            return [];
        }

        try {
            return $this->connection->fetchAllAssociative(
                'SELECT * FROM '.self::TABLE.' ORDER BY id DESC LIMIT '.max(1, min($limit, 200)),
            );
        } catch (\Throwable $e) {
            $this->fail('recent', $e);

            return [];
        }
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function forFinding(int $findingId): array
    {
        if (!$this->isAvailable()) {
            return [];
        }

        try {
            return $this->connection->fetchAllAssociative(
                'SELECT * FROM '.self::TABLE.' WHERE findingId = :id ORDER BY id DESC',
                ['id' => $findingId],
            );
        } catch (\Throwable $e) {
            $this->fail('forFinding', $e);

            return [];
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
        $this->logger?->warning('Security Suite remediation history store failed.', ['operation' => $operation, 'message' => $e->getMessage()]);
    }
}
