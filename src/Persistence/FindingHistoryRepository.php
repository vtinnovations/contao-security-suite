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
use Vtinnovations\ContaoSecuritySuite\Enum\FindingHistoryAction;

/**
 * Append-only lifecycle history for findings (tl_secsuite_finding_history).
 *
 * Writes are best-effort: a history-store failure logs and is swallowed so it
 * can never break a scan or an administrator action. Reads fail safe to [].
 */
final class FindingHistoryRepository
{
    private const TABLE = 'tl_secsuite_finding_history';

    private ?bool $available = null;

    public function __construct(
        private readonly Connection $connection,
        private readonly Clock $clock,
        private readonly ?LoggerInterface $logger = null,
    ) {
    }

    public function record(
        int $findingId,
        string $checkKey,
        FindingHistoryAction $action,
        ?string $fromStatus,
        ?string $toStatus,
        ?string $severity = null,
        ?string $actor = null,
        ?string $reason = null,
        ?int $scanId = null,
    ): void {
        if (!$this->isAvailable()) {
            return;
        }

        $now = $this->clock->now()->getTimestamp();

        try {
            $this->connection->insert(self::TABLE, [
                'tstamp' => $now,
                'findingId' => $findingId,
                'checkKey' => mb_substr($checkKey, 0, 96),
                'action' => $action->value,
                'fromStatus' => $fromStatus,
                'toStatus' => $toStatus,
                'severity' => $severity,
                'actor' => null !== $actor ? mb_substr($actor, 0, 64) : null,
                'reason' => null !== $reason ? mb_substr($reason, 0, 2000) : null,
                'scanId' => $scanId,
                'createdAt' => $now,
            ]);
        } catch (\Throwable $e) {
            $this->logger?->warning('Security Suite could not append finding history.', [
                'finding' => $findingId,
                'action' => $action->value,
                'message' => $e->getMessage(),
            ]);
        }
    }

    /**
     * @return list<FindingHistoryRecord> oldest first
     */
    public function forFinding(int $findingId): array
    {
        if (!$this->isAvailable()) {
            return [];
        }

        try {
            $rows = $this->connection->fetchAllAssociative(
                'SELECT * FROM '.self::TABLE.' WHERE findingId = :id ORDER BY createdAt ASC, id ASC',
                ['id' => $findingId],
            );
        } catch (\Throwable $e) {
            $this->logger?->warning('Security Suite finding history read failed.', ['message' => $e->getMessage()]);

            return [];
        }

        return array_map(FindingHistoryRecord::fromRow(...), $rows);
    }

    /**
     * Delete history rows older than the cutoff. Used by the retention service;
     * the finding rows themselves are unaffected.
     */
    public function purgeOlderThan(\DateTimeImmutable $cutoff): int
    {
        if (!$this->isAvailable()) {
            return 0;
        }

        try {
            return (int) $this->connection->executeStatement(
                'DELETE FROM '.self::TABLE.' WHERE createdAt < :cutoff',
                ['cutoff' => $cutoff->getTimestamp()],
            );
        } catch (\Throwable $e) {
            $this->logger?->warning('Security Suite could not purge finding history.', ['message' => $e->getMessage()]);

            return 0;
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
}
