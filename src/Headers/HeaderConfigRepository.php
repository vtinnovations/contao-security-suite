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

namespace Vtinnovations\ContaoSecuritySuite\Headers;

use Doctrine\DBAL\Connection;
use Psr\Log\LoggerInterface;
use Vtinnovations\ContaoSecuritySuite\Clock\Clock;

/**
 * Per-website-root application-header configuration (tl_secsuite_header_config),
 * keyed by `pageId` (unique). Reads fail safe; each root is fully independent.
 */
final class HeaderConfigRepository
{
    private const TABLE = 'tl_secsuite_header_config';

    private ?bool $available = null;

    public function __construct(
        private readonly Connection $connection,
        private readonly Clock $clock,
        private readonly ?LoggerInterface $logger = null,
    ) {
    }

    public function forPage(int $pageId): HeaderConfigRecord
    {
        if (!$this->isAvailable()) {
            return HeaderConfigRecord::empty($pageId);
        }

        try {
            $row = $this->connection->fetchAssociative('SELECT * FROM '.self::TABLE.' WHERE pageId = :id', ['id' => $pageId]);
        } catch (\Throwable $e) {
            $this->fail('forPage', $e);

            return HeaderConfigRecord::empty($pageId);
        }

        return false === $row ? HeaderConfigRecord::empty($pageId) : HeaderConfigRecord::fromRow($row);
    }

    /**
     * @return list<HeaderConfigRecord>
     */
    public function allManaged(): array
    {
        if (!$this->isAvailable()) {
            return [];
        }

        try {
            $rows = $this->connection->fetchAllAssociative('SELECT * FROM '.self::TABLE.' WHERE managed = 1');
        } catch (\Throwable $e) {
            $this->fail('allManaged', $e);

            return [];
        }

        return array_map(HeaderConfigRecord::fromRow(...), $rows);
    }

    public function saveDraft(int $pageId, string $preset, AppHeaderPolicy $policy, string $actor): void
    {
        $this->upsert($pageId, $this->columns($preset, $policy) + [
            'tstamp' => $this->clock->now()->getTimestamp(),
            'updatedBy' => mb_substr($actor, 0, 64),
        ]);
    }

    public function markApplied(int $pageId, string $preset, AppHeaderPolicy $policy, string $actor): void
    {
        $now = $this->clock->now()->getTimestamp();

        $this->upsert($pageId, $this->columns($preset, $policy) + [
            'tstamp' => $now,
            'managed' => 1,
            'appliedAt' => $now,
            'updatedBy' => mb_substr($actor, 0, 64),
        ]);
    }

    public function markUnmanaged(int $pageId, string $actor): void
    {
        if (!$this->isAvailable()) {
            return;
        }

        try {
            $this->connection->update(self::TABLE, [
                'tstamp' => $this->clock->now()->getTimestamp(),
                'managed' => 0,
                'updatedBy' => mb_substr($actor, 0, 64),
            ], ['pageId' => $pageId]);
        } catch (\Throwable $e) {
            $this->fail('markUnmanaged', $e);
        }
    }

    /**
     * @return array<string, mixed>
     */
    private function columns(string $preset, AppHeaderPolicy $policy): array
    {
        return [
            'preset' => mb_substr($preset, 0, 24),
            'contentTypeOptions' => $policy->contentTypeOptions ? 1 : 0,
            'referrerPolicy' => $policy->referrerPolicy,
            'frameOptions' => $policy->frameOptions,
            'permissionsPolicy' => json_encode($policy->permissionsPolicy, JSON_UNESCAPED_SLASHES),
            'crossOriginOpenerPolicy' => $policy->crossOriginOpenerPolicy,
            'crossOriginResourcePolicy' => $policy->crossOriginResourcePolicy,
            'crossOriginEmbedderPolicy' => $policy->crossOriginEmbedderPolicy,
            'customHeaders' => json_encode($policy->customHeaders, JSON_UNESCAPED_SLASHES),
        ];
    }

    /**
     * @param array<string, mixed> $data
     */
    private function upsert(int $pageId, array $data): void
    {
        if (!$this->isAvailable()) {
            return;
        }

        try {
            $existing = $this->connection->fetchOne('SELECT id FROM '.self::TABLE.' WHERE pageId = :id', ['id' => $pageId]);

            if (false !== $existing) {
                $this->connection->update(self::TABLE, $data, ['pageId' => $pageId]);

                return;
            }

            $this->connection->insert(self::TABLE, ['pageId' => $pageId] + $data);
        } catch (\Throwable $e) {
            $this->fail('upsert', $e);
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
        $this->logger?->warning('Security Suite header config store failed.', ['operation' => $operation, 'message' => $e->getMessage()]);
    }
}
