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

/** Tracks only Security Suite-owned external actions and their expiry. */
final class ExternalEnforcementRepository
{
    private const TABLE = 'tl_secsuite_external_block';
    private ?bool $available = null;

    public function __construct(private readonly Connection $connection, private readonly Clock $clock)
    {
    }

    public function queueBlock(string $ip, string $provider, ?int $expiresAt, string $reason): ?ExternalEnforcementRecord
    {
        if (!$this->isAvailable()) return null;
        $now = $this->clock->now()->getTimestamp();
        try {
            $existing = $this->connection->fetchAssociative('SELECT * FROM '.self::TABLE.' WHERE ip = :ip AND provider = :provider AND status IN (\'pending\',\'active\',\'failed\') ORDER BY id DESC LIMIT 1', ['ip' => $ip, 'provider' => $provider]);
            $data = ['tstamp' => $now, 'ip' => $ip, 'provider' => $provider, 'operation' => 'block', 'status' => 'pending', 'expiresAt' => $expiresAt, 'reason' => mb_substr($reason, 0, 255), 'nextAttemptAt' => $now, 'updatedAt' => $now];
            if (false === $existing) $this->connection->insert(self::TABLE, [...$data, 'externalId' => null, 'attempts' => 0, 'lastError' => null]);
            else $this->connection->update(self::TABLE, $data, ['id' => (int) $existing['id']]);
            return $this->findLatest($ip, $provider);
        } catch (\Throwable) { return null; }
    }

    public function queueUnblock(ExternalEnforcementRecord $record): bool
    {
        if (!$this->isAvailable() || null === $record->externalId) return false;
        try { return 1 === $this->connection->update(self::TABLE, ['tstamp' => $this->clock->now()->getTimestamp(), 'operation' => 'unblock', 'status' => 'pending', 'nextAttemptAt' => $this->clock->now()->getTimestamp()], ['id' => $record->id]); } catch (\Throwable) { return false; }
    }

    /** @return list<ExternalEnforcementRecord> */
    public function pending(int $limit = 20): array
    {
        if (!$this->isAvailable()) return [];
        try {
            $rows = $this->connection->fetchAllAssociative('SELECT * FROM '.self::TABLE.' WHERE status IN (\'pending\',\'failed\') AND nextAttemptAt <= :now AND attempts < 5 ORDER BY updatedAt ASC LIMIT '.max(1, min(50, $limit)), ['now' => $this->clock->now()->getTimestamp()]);
            return array_map(ExternalEnforcementRecord::fromRow(...), $rows);
        } catch (\Throwable) { return []; }
    }

    /** @return list<ExternalEnforcementRecord> */
    public function dueForExpiry(int $limit = 20): array
    {
        if (!$this->isAvailable()) return [];
        try {
            $rows = $this->connection->fetchAllAssociative('SELECT * FROM '.self::TABLE.' WHERE status = \'active\' AND expiresAt IS NOT NULL AND expiresAt <= :now ORDER BY expiresAt ASC LIMIT '.max(1, min(50, $limit)), ['now' => $this->clock->now()->getTimestamp()]);
            return array_map(ExternalEnforcementRecord::fromRow(...), $rows);
        } catch (\Throwable) { return []; }
    }

    /** @return list<ExternalEnforcementRecord> */
    public function forIps(array $ips): array
    {
        if (!$this->isAvailable() || [] === $ips) return [];
        $ips = array_values(array_filter(array_map('strval', $ips)));
        if ([] === $ips) return [];
        try {
            $placeholders = implode(',', array_fill(0, count($ips), '?'));
            $rows = $this->connection->fetchAllAssociative('SELECT * FROM '.self::TABLE.' WHERE ip IN ('.$placeholders.') AND status IN (\'pending\',\'active\',\'failed\') ORDER BY updatedAt DESC', $ips);
            return array_map(ExternalEnforcementRecord::fromRow(...), $rows);
        } catch (\Throwable) { return []; }
    }

    public function markActive(int $id, string $externalId): void
    {
        if (!$this->isAvailable()) return;
        $this->connection->update(self::TABLE, ['status' => 'active', 'externalId' => mb_substr($externalId, 0, 128), 'lastError' => null, 'updatedAt' => $this->clock->now()->getTimestamp(), 'tstamp' => $this->clock->now()->getTimestamp()], ['id' => $id]);
    }

    public function markExpired(int $id): void
    {
        if (!$this->isAvailable()) return;
        $this->connection->update(self::TABLE, ['status' => 'expired', 'updatedAt' => $this->clock->now()->getTimestamp(), 'tstamp' => $this->clock->now()->getTimestamp()], ['id' => $id]);
    }

    public function markFailed(int $id, string $error): void
    {
        if (!$this->isAvailable()) return;
        $now = $this->clock->now()->getTimestamp();
        $this->connection->executeStatement('UPDATE '.self::TABLE.' SET status = :status, attempts = attempts + 1, lastError = :error, nextAttemptAt = :next, updatedAt = :now, tstamp = :now WHERE id = :id', ['status' => 'failed', 'error' => mb_substr($error, 0, 255), 'next' => $now + 300, 'now' => $now, 'id' => $id]);
    }

    public function findLatest(string $ip, string $provider): ?ExternalEnforcementRecord
    {
        if (!$this->isAvailable()) return null;
        try { $row = $this->connection->fetchAssociative('SELECT * FROM '.self::TABLE.' WHERE ip = :ip AND provider = :provider ORDER BY id DESC LIMIT 1', ['ip' => $ip, 'provider' => $provider]); return false === $row ? null : ExternalEnforcementRecord::fromRow($row); } catch (\Throwable) { return null; }
    }

    public function purgeOlderThan(\DateTimeImmutable $cutoff): int
    {
        if (!$this->isAvailable()) return 0;

        try {
            return (int) $this->connection->executeStatement(
                'DELETE FROM '.self::TABLE." WHERE status IN ('expired','failed') AND updatedAt < :cutoff",
                ['cutoff' => $cutoff->getTimestamp()],
            );
        } catch (\Throwable) { return 0; }
    }

    public function isAvailable(): bool
    {
        if (null !== $this->available) return $this->available;
        try { return $this->available = $this->connection->createSchemaManager()->tablesExist([self::TABLE]); } catch (\Throwable) { return $this->available = false; }
    }
}
