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
use Vtinnovations\ContaoSecuritySuite\Csp\CspBuildRequest;

/**
 * Per-website-root Security Suite CSP editor state (tl_secsuite_csp_config),
 * keyed by `pageId` (unique). Reads fail safe; writes surface their errors to
 * the applicator so a failed write can roll the transaction back.
 *
 * Each website root is completely independent: every method is scoped by
 * `pageId` and nothing ever copies one root's configuration to another.
 */
final class CspConfigRepository
{
    private const TABLE = 'tl_secsuite_csp_config';

    private ?bool $available = null;

    public function __construct(
        private readonly Connection $connection,
        private readonly Clock $clock,
        private readonly ?LoggerInterface $logger = null,
    ) {
    }

    public function forPage(int $pageId): CspConfigRecord
    {
        if (!$this->isAvailable()) {
            return CspConfigRecord::empty($pageId);
        }

        try {
            $row = $this->connection->fetchAssociative('SELECT * FROM '.self::TABLE.' WHERE pageId = :id', ['id' => $pageId]);
        } catch (\Throwable $e) {
            $this->fail('forPage', $e);

            return CspConfigRecord::empty($pageId);
        }

        return false === $row ? CspConfigRecord::empty($pageId) : CspConfigRecord::fromRow($row);
    }

    /**
     * Persists the editor inputs (presets, custom rules, baseline, opt-ins)
     * without touching `managed` / `compiledPolicy` / `tl_page`.
     */
    public function saveDraft(int $pageId, CspBuildRequest $request, string $actor): void
    {
        if (!$this->isAvailable()) {
            return;
        }

        $now = $this->clock->now()->getTimestamp();

        $data = [
            'tstamp' => $now,
            'includeBaseline' => $request->includeBaseline ? 1 : 0,
            'allowUnsafeInlineScript' => $request->allowUnsafeInlineScript ? 1 : 0,
            'allowUnsafeInlineStyle' => $request->allowUnsafeInlineStyle ? 1 : 0,
            'presets' => json_encode($request->selectedPresets, JSON_UNESCAPED_SLASHES),
            'customRules' => $request->customRules,
            'updatedBy' => mb_substr($actor, 0, 64),
        ];

        $this->upsert($pageId, $data);
    }

    public function markApplied(int $pageId, string $compiledPolicy, string $actor): void
    {
        if (!$this->isAvailable()) {
            return;
        }

        $now = $this->clock->now()->getTimestamp();

        $this->upsert($pageId, [
            'tstamp' => $now,
            'managed' => 1,
            'compiledPolicy' => $compiledPolicy,
            'appliedAt' => $now,
            'updatedBy' => mb_substr($actor, 0, 64),
        ]);
    }

    public function markUnmanaged(int $pageId, string $actor): void
    {
        if (!$this->isAvailable()) {
            return;
        }

        $this->connection->update(self::TABLE, [
            'tstamp' => $this->clock->now()->getTimestamp(),
            'managed' => 0,
            'updatedBy' => mb_substr($actor, 0, 64),
        ], ['pageId' => $pageId]);
    }

    /**
     * @return list<CspConfigRecord>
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

        return array_map(CspConfigRecord::fromRow(...), $rows);
    }

    /**
     * @param array<string, mixed> $data
     */
    private function upsert(int $pageId, array $data): void
    {
        $existing = $this->connection->fetchOne('SELECT id FROM '.self::TABLE.' WHERE pageId = :id', ['id' => $pageId]);

        if (false !== $existing) {
            $this->connection->update(self::TABLE, $data, ['pageId' => $pageId]);

            return;
        }

        $this->connection->insert(self::TABLE, ['pageId' => $pageId] + $data);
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
        $this->logger?->warning('Security Suite CSP config store read failed.', ['operation' => $operation, 'message' => $e->getMessage()]);
    }
}
