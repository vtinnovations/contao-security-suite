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
 * Database key/value access for tl_secsuite_setting. Every read fails safe (a
 * missing table or a read error yields "no stored value" so the coded defaults
 * apply) and results are memoised for the request.
 */
final class SettingsRepository
{
    private const TABLE = 'tl_secsuite_setting';

    private ?bool $available = null;

    /** @var array<string, string>|null */
    private ?array $cache = null;

    public function __construct(
        private readonly Connection $connection,
        private readonly Clock $clock,
        private readonly ?LoggerInterface $logger = null,
    ) {
    }

    /**
     * @return array<string, string> stored key => stored string value
     */
    public function all(): array
    {
        if (null !== $this->cache) {
            return $this->cache;
        }

        if (!$this->isAvailable()) {
            return $this->cache = [];
        }

        try {
            $rows = $this->connection->fetchAllAssociative('SELECT name, value FROM '.self::TABLE);
        } catch (\Throwable $e) {
            $this->fail('all', $e);

            return $this->cache = [];
        }

        $out = [];
        foreach ($rows as $row) {
            $out[(string) $row['name']] = (string) ($row['value'] ?? '');
        }

        return $this->cache = $out;
    }

    /**
     * @param array<string, string> $values key => serialised string value
     */
    public function saveMany(array $values, string $actor): void
    {
        if (!$this->isAvailable() || [] === $values) {
            return;
        }

        $now = $this->clock->now()->getTimestamp();

        try {
            $this->connection->transactional(function (Connection $c) use ($values, $actor, $now): void {
                foreach ($values as $key => $value) {
                    $exists = $c->fetchOne('SELECT id FROM '.self::TABLE.' WHERE name = :name', ['name' => $key]);
                    $data = ['tstamp' => $now, 'value' => $value, 'updatedBy' => mb_substr($actor, 0, 64), 'updatedAt' => $now];

                    if (false !== $exists) {
                        $c->update(self::TABLE, $data, ['name' => $key]);
                    } else {
                        $c->insert(self::TABLE, ['name' => $key] + $data);
                    }
                }
            });
        } catch (\Throwable $e) {
            $this->fail('saveMany', $e);
        }

        $this->cache = null;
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
        $this->logger?->warning('Security Suite settings store operation failed.', ['operation' => $operation, 'message' => $e->getMessage()]);
    }
}
