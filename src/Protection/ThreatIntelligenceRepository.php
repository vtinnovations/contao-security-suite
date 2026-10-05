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

/** Bounded cache and work queue for optional source enrichment. */
final class ThreatIntelligenceRepository
{
    private const TABLE = 'tl_secsuite_intelligence';
    private ?bool $available = null;
    public function __construct(private readonly Connection $connection, private readonly Clock $clock) {}

    public function schedule(string $ip, string $provider): void
    {
        if (!$this->isAvailable()) return;
        try {
            $now = $this->clock->now()->getTimestamp();
            $existing = $this->connection->fetchOne('SELECT id FROM '.self::TABLE.' WHERE ip = :ip AND provider = :provider', ['ip' => $ip, 'provider' => $provider]);
            if (false === $existing) $this->connection->insert(self::TABLE, ['ip' => $ip, 'provider' => $provider, 'status' => 'pending', 'fetchedAt' => 0, 'expiresAt' => 0, 'updatedAt' => $now, 'tstamp' => $now]);
            else $this->connection->update(self::TABLE, ['status' => 'pending', 'updatedAt' => $now, 'tstamp' => $now], ['id' => (int) $existing]);
        } catch (\Throwable) {}
    }

    public function fresh(string $ip, string $provider, int $now): ?ThreatIntelligenceRecord
    {
        if (!$this->isAvailable()) return null;
        try { $row = $this->connection->fetchAssociative('SELECT * FROM '.self::TABLE.' WHERE ip = :ip AND provider = :provider AND status = \'ready\' AND expiresAt > :now', ['ip' => $ip, 'provider' => $provider, 'now' => $now]); return false === $row ? null : ThreatIntelligenceRecord::fromRow($row); } catch (\Throwable) { return null; }
    }

    /** @return list<ThreatIntelligenceRecord> */
    public function pending(int $limit = 20): array
    {
        if (!$this->isAvailable()) return [];
        try { $rows = $this->connection->fetchAllAssociative('SELECT * FROM '.self::TABLE.' WHERE status = \'pending\' ORDER BY updatedAt ASC LIMIT '.max(1, min(50, $limit))); return array_map(ThreatIntelligenceRecord::fromRow(...), $rows); } catch (\Throwable) { return []; }
    }

    public function save(string $ip, string $provider, ThreatIntelligenceResult $result, int $ttl): void
    {
        if (!$this->isAvailable()) return;
        $now = $this->clock->now()->getTimestamp();
        $data = ['status' => $result->success ? 'ready' : 'failed', 'abuseConfidence' => $result->abuseConfidence, 'asn' => $result->asn, 'organisation' => $result->organisation, 'country' => $result->country, 'tor' => null === $result->tor ? null : ($result->tor ? 1 : 0), 'fetchedAt' => $now, 'expiresAt' => $now + max(3600, $ttl), 'lastError' => $result->success ? null : mb_substr($result->message, 0, 255), 'updatedAt' => $now, 'tstamp' => $now];
        try { $existing = $this->connection->fetchOne('SELECT id FROM '.self::TABLE.' WHERE ip = :ip AND provider = :provider', ['ip' => $ip, 'provider' => $provider]); if (false === $existing) $this->connection->insert(self::TABLE, ['ip' => $ip, 'provider' => $provider, ...$data]); else $this->connection->update(self::TABLE, $data, ['id' => (int) $existing]); } catch (\Throwable) {}
    }

    /** @return list<ThreatIntelligenceRecord> */
    public function forIps(array $ips): array
    {
        if (!$this->isAvailable() || [] === $ips) return [];
        $ips = array_values(array_filter(array_map('strval', $ips))); if ([] === $ips) return [];
        try { $p = implode(',', array_fill(0, count($ips), '?')); $rows = $this->connection->fetchAllAssociative('SELECT * FROM '.self::TABLE.' WHERE ip IN ('.$p.') ORDER BY fetchedAt DESC', $ips); return array_map(ThreatIntelligenceRecord::fromRow(...), $rows); } catch (\Throwable) { return []; }
    }

    public function purgeOlderThan(\DateTimeImmutable $cutoff): int
    {
        if (!$this->isAvailable()) return 0;

        try {
            return (int) $this->connection->executeStatement(
                'DELETE FROM '.self::TABLE.' WHERE updatedAt < :cutoff',
                ['cutoff' => $cutoff->getTimestamp()],
            );
        } catch (\Throwable) { return 0; }
    }

    public function isAvailable(): bool { if (null !== $this->available) return $this->available; try { return $this->available = $this->connection->createSchemaManager()->tablesExist([self::TABLE]); } catch (\Throwable) { return $this->available = false; } }
}
