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

namespace Vtinnovations\ContaoSecuritySuite\Settings;

use Doctrine\DBAL\Connection;
use Psr\Log\LoggerInterface;
use Vtinnovations\ContaoSecuritySuite\Clock\Clock;

/**
 * The audit trail for security-relevant setting changes (tl_secsuite_setting_log).
 * Cosmetic preferences are never written here. Values are short strings and are
 * never secrets — the settings store holds no credentials.
 */
final class SettingsChangeLog
{
    private const TABLE = 'tl_secsuite_setting_log';

    private ?bool $available = null;

    public function __construct(
        private readonly Connection $connection,
        private readonly Clock $clock,
        private readonly ?LoggerInterface $logger = null,
    ) {
    }

    public function record(string $key, string $category, ?string $oldValue, ?string $newValue, string $actor): void
    {
        if (!$this->isAvailable()) {
            return;
        }

        $now = $this->clock->now()->getTimestamp();

        try {
            $this->connection->insert(self::TABLE, [
                'tstamp' => $now,
                'settingKey' => mb_substr($key, 0, 64),
                'category' => mb_substr($category, 0, 32),
                'oldValue' => null !== $oldValue ? mb_substr($oldValue, 0, 255) : null,
                'newValue' => null !== $newValue ? mb_substr($newValue, 0, 255) : null,
                'actor' => mb_substr($actor, 0, 64),
                'changedAt' => $now,
            ]);
        } catch (\Throwable $e) {
            $this->logger?->warning('Security Suite could not record a setting change.', ['key' => $key, 'message' => $e->getMessage()]);
        }
    }

    /**
     * @return list<array{key: string, category: string, oldValue: ?string, newValue: ?string, actor: string, changedAt: \DateTimeImmutable}>
     */
    public function recent(int $limit = 25): array
    {
        if (!$this->isAvailable()) {
            return [];
        }

        try {
            $rows = $this->connection->fetchAllAssociative(
                'SELECT * FROM '.self::TABLE.' ORDER BY changedAt DESC, id DESC LIMIT '.max(1, $limit),
            );
        } catch (\Throwable $e) {
            $this->logger?->warning('Security Suite could not read the setting change history.', ['message' => $e->getMessage()]);

            return [];
        }

        return array_map(static fn (array $r): array => [
            'key' => (string) $r['settingKey'],
            'category' => (string) $r['category'],
            'oldValue' => null !== $r['oldValue'] ? (string) $r['oldValue'] : null,
            'newValue' => null !== $r['newValue'] ? (string) $r['newValue'] : null,
            'actor' => (string) $r['actor'],
            'changedAt' => (new \DateTimeImmutable())->setTimestamp((int) $r['changedAt']),
        ], $rows);
    }

    private function isAvailable(): bool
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
