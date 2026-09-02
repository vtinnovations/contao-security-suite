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

namespace Vtinnovations\ContaoSecuritySuite\Files;

use Doctrine\DBAL\Connection;
use Psr\Log\LoggerInterface;
use Vtinnovations\ContaoSecuritySuite\Clock\Clock;

/**
 * Read/write access to the file-integrity baseline (tl_secsuite_file_baseline).
 * It stores a hash, size and modification time per file — never file contents.
 * Establishing or replacing the baseline is a deliberate, whole-set operation
 * (see {@see self::replaceAll()}); a scan never writes here.
 */
final class FileBaselineRepository
{
    private const TABLE = 'tl_secsuite_file_baseline';

    private ?bool $available = null;

    public function __construct(
        private readonly Connection $connection,
        private readonly Clock $clock,
        private readonly ?LoggerInterface $logger = null,
    ) {
    }

    public function isEstablished(): bool
    {
        return $this->count() > 0;
    }

    public function count(): int
    {
        if (!$this->isAvailable()) {
            return 0;
        }

        try {
            return (int) $this->connection->fetchOne('SELECT COUNT(*) FROM '.self::TABLE);
        } catch (\Throwable $e) {
            $this->fail('count', $e);

            return 0;
        }
    }

    public function establishedAt(): ?\DateTimeImmutable
    {
        if (!$this->isAvailable()) {
            return null;
        }

        try {
            $ts = $this->connection->fetchOne('SELECT MAX(baselineAt) FROM '.self::TABLE);
        } catch (\Throwable $e) {
            $this->fail('establishedAt', $e);

            return null;
        }

        return null !== $ts && (int) $ts > 0 ? (new \DateTimeImmutable())->setTimestamp((int) $ts) : null;
    }

    /**
     * @return array<string, FileBaselineEntry> keyed by path
     */
    public function all(): array
    {
        if (!$this->isAvailable()) {
            return [];
        }

        try {
            $rows = $this->connection->fetchAllAssociative('SELECT * FROM '.self::TABLE);
        } catch (\Throwable $e) {
            $this->fail('all', $e);

            return [];
        }

        $entries = [];

        foreach ($rows as $row) {
            $entry = FileBaselineEntry::fromRow($row);
            $entries[$entry->path] = $entry;
        }

        return $entries;
    }

    /**
     * Replaces the entire baseline with the given scanned files, transactionally.
     *
     * @param list<ScannedFile> $files
     */
    public function replaceAll(array $files, FileClassifier $classifier): int
    {
        if (!$this->isAvailable()) {
            return 0;
        }

        $now = $this->clock->now()->getTimestamp();
        $written = 0;

        try {
            $this->connection->transactional(function (Connection $c) use ($files, $classifier, $now, &$written): void {
                $c->executeStatement('DELETE FROM '.self::TABLE);

                foreach ($files as $file) {
                    if (!$classifier->belongsInBaseline($file)) {
                        continue;
                    }

                    $c->insert(self::TABLE, [
                        'tstamp' => $now,
                        'path' => mb_substr($file->path, 0, 512),
                        'hash' => (string) $file->hash,
                        'size' => $file->size,
                        'modifiedAt' => $file->modifiedAt,
                        'classification' => $classifier->classify($file),
                        'baselineAt' => $now,
                    ]);
                    ++$written;
                }
            });
        } catch (\Throwable $e) {
            $this->fail('replaceAll', $e);

            return 0;
        }

        return $written;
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
        $this->logger?->warning('Security Suite file baseline store failed.', ['operation' => $operation, 'message' => $e->getMessage()]);
    }
}
