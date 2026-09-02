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
 * Append-only snapshots of a website root's native CSP state before the
 * Security Suite modified it (tl_secsuite_csp_backup). The most recent row for a
 * page is the restore target.
 *
 * Writes run inside the applicator's transaction so a snapshot and the change it
 * protects are committed together or not at all.
 */
final class CspBackupRepository
{
    private const TABLE = 'tl_secsuite_csp_backup';

    private ?bool $available = null;

    public function __construct(
        private readonly Connection $connection,
        private readonly Clock $clock,
        private readonly ?LoggerInterface $logger = null,
    ) {
    }

    /**
     * @param array{enableCsp: bool, csp: string, cspReportOnly: bool, cspReportLog: bool} $nativeState
     */
    public function capture(int $pageId, array $nativeState, string $reason, bool $wasManaged, string $actor): void
    {
        $now = $this->clock->now()->getTimestamp();

        $this->connection->insert(self::TABLE, [
            'tstamp' => $now,
            'pageId' => $pageId,
            'takenAt' => $now,
            'takenBy' => mb_substr($actor, 0, 64),
            'reason' => mb_substr($reason, 0, 32),
            'wasSecuritySuiteManaged' => $wasManaged ? 1 : 0,
            'prevEnableCsp' => $nativeState['enableCsp'] ? 1 : 0,
            'prevReportOnly' => $nativeState['cspReportOnly'] ? 1 : 0,
            'prevReportLog' => $nativeState['cspReportLog'] ? 1 : 0,
            'prevCsp' => $nativeState['csp'],
        ]);
    }

    public function latestFor(int $pageId): ?CspBackupRecord
    {
        if (!$this->isAvailable()) {
            return null;
        }

        try {
            $row = $this->connection->fetchAssociative(
                'SELECT * FROM '.self::TABLE.' WHERE pageId = :id ORDER BY takenAt DESC, id DESC LIMIT 1',
                ['id' => $pageId],
            );
        } catch (\Throwable $e) {
            $this->fail('latestFor', $e);

            return null;
        }

        return false === $row ? null : CspBackupRecord::fromRow($row);
    }

    /**
     * The oldest snapshot for a page — the state before the Security Suite ever
     * touched it. Used by "restore" so a chain of Security-Suite changes reverts
     * to the genuine original, not the previous Security-Suite version.
     */
    public function originalFor(int $pageId): ?CspBackupRecord
    {
        if (!$this->isAvailable()) {
            return null;
        }

        try {
            $row = $this->connection->fetchAssociative(
                'SELECT * FROM '.self::TABLE.' WHERE pageId = :id AND wasSecuritySuiteManaged = 0 ORDER BY takenAt ASC, id ASC LIMIT 1',
                ['id' => $pageId],
            );
        } catch (\Throwable $e) {
            $this->fail('originalFor', $e);

            return null;
        }

        return false === $row ? $this->latestFor($pageId) : CspBackupRecord::fromRow($row);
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
        $this->logger?->warning('Security Suite CSP backup store read failed.', ['operation' => $operation, 'message' => $e->getMessage()]);
    }
}
