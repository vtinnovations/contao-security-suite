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

namespace Vtinnovations\ContaoSecuritySuite\Protection;

use Doctrine\DBAL\Connection;
use Vtinnovations\ContaoSecuritySuite\Clock\Clock;

final class BackendLockdownRepository
{
    private const TABLE = 'tl_secsuite_lockdown';
    private ?bool $available = null;

    public function __construct(private readonly Connection $connection, private readonly Clock $clock)
    {
    }

    public function current(): BackendLockdownState
    {
        if (!$this->isAvailable()) return new BackendLockdownState(false);
        try {
            $row = $this->connection->fetchAssociative('SELECT * FROM '.self::TABLE.' WHERE id = 1');
            if (false === $row) return new BackendLockdownState(false);
            return new BackendLockdownState((bool) $row['active'], (int) $row['enabledAt'], null !== $row['expiresAt'] ? (int) $row['expiresAt'] : null, null !== $row['actor'] ? (string) $row['actor'] : null);
        } catch (\Throwable) { return new BackendLockdownState(false); }
    }

    public function enable(?int $expiresAt, string $actor): BackendLockdownState
    {
        if (!$this->isAvailable()) return new BackendLockdownState(false);
        $now = $this->clock->now()->getTimestamp();
        $existing = $this->connection->fetchOne('SELECT id FROM '.self::TABLE.' WHERE id = 1');
        $data = ['tstamp' => $now, 'active' => 1, 'enabledAt' => $now, 'expiresAt' => $expiresAt, 'actor' => mb_substr($actor, 0, 64)];
        if (false === $existing) $this->connection->insert(self::TABLE, ['id' => 1, ...$data]);
        else $this->connection->update(self::TABLE, $data, ['id' => 1]);
        return new BackendLockdownState(true, $now, $expiresAt, $actor);
    }

    public function disable(string $actor): bool
    {
        if (!$this->isAvailable()) return false;
        return 1 === $this->connection->update(self::TABLE, ['tstamp' => $this->clock->now()->getTimestamp(), 'active' => 0, 'actor' => mb_substr($actor, 0, 64)], ['id' => 1]);
    }

    public function isAvailable(): bool
    {
        if (null !== $this->available) return $this->available;
        try { return $this->available = $this->connection->createSchemaManager()->tablesExist([self::TABLE]); } catch (\Throwable) { return $this->available = false; }
    }
}
