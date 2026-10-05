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

/** One short-lived counter per source/action/window, not one row per submission. */
final class RequestAbuseRepository
{
    private const TABLE = 'tl_secsuite_request_window';
    private ?bool $available = null;

    public function __construct(private readonly Connection $connection, private readonly Clock $clock) {}

    public function hit(string $ip, string $action, int $windowSeconds): int
    {
        if (!$this->isAvailable() || '' === $ip) { return 0; }
        $now = $this->clock->now()->getTimestamp();
        $start = intdiv($now, max(60, $windowSeconds)) * max(60, $windowSeconds);
        try {
            $row = $this->connection->fetchAssociative('SELECT id, hits FROM '.self::TABLE.' WHERE ip = :ip AND action = :action AND windowStart = :start', ['ip' => $ip, 'action' => $action, 'start' => $start]);
            if (false === $row) {
                $this->connection->insert(self::TABLE, ['tstamp' => $now, 'ip' => $ip, 'action' => $action, 'windowStart' => $start, 'hits' => 1, 'lastSeen' => $now]);
                return 1;
            }
            $hits = (int) $row['hits'] + 1;
            $this->connection->update(self::TABLE, ['tstamp' => $now, 'hits' => min(1000000, $hits), 'lastSeen' => $now], ['id' => (int) $row['id']]);
            return $hits;
        } catch (\Throwable) { return 0; }
    }

    public function purgeOlderThan(\DateTimeImmutable $cutoff): int
    {
        if (!$this->isAvailable()) { return 0; }
        try { return (int) $this->connection->executeStatement('DELETE FROM '.self::TABLE.' WHERE lastSeen < :cutoff', ['cutoff' => $cutoff->getTimestamp()]); } catch (\Throwable) { return 0; }
    }

    public function isAvailable(): bool
    {
        if (null !== $this->available) { return $this->available; }
        try { return $this->available = $this->connection->createSchemaManager()->tablesExist([self::TABLE]); } catch (\Throwable) { return $this->available = false; }
    }
}
