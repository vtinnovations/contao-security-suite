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

/** Persistent per-alert cooldown and suppression counter. */
final class NotificationRepository
{
    private const TABLE = 'tl_secsuite_notification';
    private ?bool $available = null;
    public function __construct(private readonly Connection $connection, private readonly Clock $clock) {}

    public function claim(string $key, int $cooldownSeconds): bool
    {
        if (!$this->isAvailable()) { return false; }
        $now = $this->clock->now()->getTimestamp();
        try {
            $row = $this->connection->fetchAssociative('SELECT * FROM '.self::TABLE.' WHERE alertKey = :key', ['key' => $key]);
            if (false === $row) {
                $this->connection->insert(self::TABLE, ['tstamp' => $now, 'alertKey' => mb_substr($key, 0, 190), 'lastSent' => $now, 'suppressed' => 0, 'lastSuppressed' => null]);
                return true;
            }
            if ((int) $row['lastSent'] + max(60, $cooldownSeconds) > $now) {
                $this->connection->update(self::TABLE, ['tstamp' => $now, 'suppressed' => min(1000000, (int) $row['suppressed'] + 1), 'lastSuppressed' => $now], ['id' => (int) $row['id']]);
                return false;
            }
            $this->connection->update(self::TABLE, ['tstamp' => $now, 'lastSent' => $now, 'suppressed' => 0], ['id' => (int) $row['id']]);
            return true;
        } catch (\Throwable) { return false; }
    }

    public function purgeOlderThan(\DateTimeImmutable $cutoff): int
    {
        if (!$this->isAvailable()) { return 0; }

        try {
            return (int) $this->connection->executeStatement(
                'DELETE FROM '.self::TABLE.' WHERE lastSent < :cutoff AND (lastSuppressed IS NULL OR lastSuppressed < :cutoff)',
                ['cutoff' => $cutoff->getTimestamp()],
            );
        } catch (\Throwable) { return 0; }
    }

    public function isAvailable(): bool
    {
        if (null !== $this->available) { return $this->available; }
        try { return $this->available = $this->connection->createSchemaManager()->tablesExist([self::TABLE]); } catch (\Throwable) { return $this->available = false; }
    }
}
