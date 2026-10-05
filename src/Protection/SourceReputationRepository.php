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
use Psr\Log\LoggerInterface;
use Vtinnovations\ContaoSecuritySuite\Clock\Clock;

/** Aggregated source state: one bounded row per IP, never one row per request. */
final class SourceReputationRepository
{
    private const TABLE = 'tl_secsuite_source';
    private ?bool $available = null;

    public function __construct(
        private readonly Connection $connection,
        private readonly Clock $clock,
        private readonly ReputationScorer $scorer,
        private readonly ?LoggerInterface $logger = null,
    ) {
    }

    public function observe(string $ip, string $kind, int $weight, ?string $reason = null, ?string $username = null, ?string $signature = null): ?SourceReputation
    {
        if (!$this->isAvailable() || '' === $ip) {
            return null;
        }

        $now = $this->clock->now()->getTimestamp();

        try {
            $current = $this->find($ip);
            $fields = $current ? $this->incrementFields($current, $kind, $username, $signature) : $this->initialFields($kind, $username, $signature);
            $score = $current ? min(100, max(0, $this->scorer->add($current, $now, $weight))) : min(100, max(0, $weight));
            $lastReason = mb_substr($reason ?? ($current?->lastReason ?? ''), 0, 255);

            if (null === $current) {
                $this->connection->insert(self::TABLE, [
                    'tstamp' => $now, 'ip' => $ip, 'firstSeen' => $now, 'lastSeen' => $now,
                    ...$fields, 'riskScore' => $score, 'lastReason' => $lastReason,
                ]);
            } else {
                $this->connection->update(self::TABLE, [
                    'tstamp' => $now, 'lastSeen' => $now, ...$fields,
                    'riskScore' => $score, 'lastReason' => $lastReason,
                ], ['id' => $current->id]);
            }

            return $this->find($ip);
        } catch (\Throwable $e) {
            $this->logger?->warning('Security Suite source profile update failed.', ['message' => $e->getMessage()]);

            return null;
        }
    }

    public function find(string $ip): ?SourceReputation
    {
        if (!$this->isAvailable()) {
            return null;
        }

        try {
            $row = $this->connection->fetchAssociative('SELECT * FROM '.self::TABLE.' WHERE ip = :ip', ['ip' => $ip]);

            return false === $row ? null : $this->fromRow($row);
        } catch (\Throwable $e) {
            $this->logger?->debug('Security Suite source profile read failed.', ['message' => $e->getMessage()]);

            return null;
        }
    }

    /** @return list<SourceReputation> */
    public function recent(int $limit = 20): array
    {
        if (!$this->isAvailable()) {
            return [];
        }

        try {
            $rows = $this->connection->fetchAllAssociative('SELECT * FROM '.self::TABLE.' ORDER BY riskScore DESC, lastSeen DESC LIMIT '.max(1, min(100, $limit)));

            return array_map($this->fromRow(...), $rows);
        } catch (\Throwable $e) {
            $this->logger?->debug('Security Suite source profile list failed.', ['message' => $e->getMessage()]);

            return [];
        }
    }

    public function countRiskySince(\DateTimeImmutable $since, int $minimum = 40): int
    {
        if (!$this->isAvailable()) {
            return 0;
        }

        try {
            return (int) $this->connection->fetchOne('SELECT COUNT(*) FROM '.self::TABLE.' WHERE lastSeen >= :since AND riskScore >= :score', ['since' => $since->getTimestamp(), 'score' => $minimum]);
        } catch (\Throwable) {
            return 0;
        }
    }

    public function purgeOlderThan(\DateTimeImmutable $cutoff): int
    {
        if (!$this->isAvailable()) {
            return 0;
        }

        try {
            return (int) $this->connection->executeStatement('DELETE FROM '.self::TABLE.' WHERE lastSeen < :cutoff AND riskScore < 10', ['cutoff' => $cutoff->getTimestamp()]);
        } catch (\Throwable) {
            return 0;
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

    /** @return array<string,mixed> */
    private function initialFields(string $kind, ?string $username, ?string $signature): array
    {
        $fields = [
            'backendFailures' => 0, 'passwordSprays' => 0, 'pathProbes' => 0,
            'blockedAttempts' => 0, 'frontendAbuseEvents' => 0,
            'dangerousUploadAttempts' => 0, 'automaticBlocks' => 0,
            'targetedUsernames' => null, 'probeSignatures' => null,
        ];

        $this->incrementKind($fields, $kind);
        $fields['targetedUsernames'] = $this->jsonList($username);
        $fields['probeSignatures'] = $this->jsonMap($signature);

        return $fields;
    }

    /** @return array<string,mixed> */
    private function incrementFields(SourceReputation $current, string $kind, ?string $username, ?string $signature): array
    {
        $fields = [
            'backendFailures' => $current->backendFailures,
            'passwordSprays' => $current->passwordSprays,
            'pathProbes' => $current->pathProbes,
            'blockedAttempts' => $current->blockedAttempts,
            'frontendAbuseEvents' => $current->frontendAbuseEvents,
            'dangerousUploadAttempts' => $current->dangerousUploadAttempts,
            'automaticBlocks' => $current->automaticBlocks,
            'targetedUsernames' => json_encode($current->targetedUsernames, JSON_UNESCAPED_SLASHES),
            'probeSignatures' => json_encode($current->probeSignatures, JSON_UNESCAPED_SLASHES),
        ];
        $this->incrementKind($fields, $kind);

        $names = $current->targetedUsernames;
        if (null !== $username && '' !== $username && !in_array($username, $names, true)) {
            $names[] = mb_substr($username, 0, 128);
            $names = array_slice($names, -20);
        }
        $fields['targetedUsernames'] = json_encode($names, JSON_UNESCAPED_SLASHES);

        $signatures = $current->probeSignatures;
        if (null !== $signature && '' !== $signature) {
            $signatures[$signature] = min(100000, (int) ($signatures[$signature] ?? 0) + 1);
            arsort($signatures);
            $signatures = array_slice($signatures, 0, 20, true);
        }
        $fields['probeSignatures'] = json_encode($signatures, JSON_UNESCAPED_SLASHES);

        return $fields;
    }

    /** @param array<string,mixed> $fields */
    private function incrementKind(array &$fields, string $kind): void
    {
        $column = match ($kind) {
            'backend_failure' => 'backendFailures', 'password_spray' => 'passwordSprays',
            'path_probe' => 'pathProbes', 'blocked_attempt' => 'blockedAttempts',
            'frontend_abuse' => 'frontendAbuseEvents', 'dangerous_upload' => 'dangerousUploadAttempts',
            'automatic_block' => 'automaticBlocks', default => null,
        };
        if (null !== $column) {
            $fields[$column] = min(1000000, (int) $fields[$column] + 1);
        }
    }

    private function jsonList(?string $value): ?string
    {
        return null === $value || '' === $value ? null : json_encode([mb_substr($value, 0, 128)], JSON_UNESCAPED_SLASHES);
    }

    private function jsonMap(?string $value): ?string
    {
        return null === $value || '' === $value ? null : json_encode([mb_substr($value, 0, 80) => 1], JSON_UNESCAPED_SLASHES);
    }

    /** @param array<string,mixed> $row */
    private function fromRow(array $row): SourceReputation
    {
        $list = json_decode((string) ($row['targetedUsernames'] ?? ''), true);
        $map = json_decode((string) ($row['probeSignatures'] ?? ''), true);

        return new SourceReputation(
            id: (int) $row['id'], ip: (string) $row['ip'], firstSeen: (int) $row['firstSeen'], lastSeen: (int) $row['lastSeen'],
            backendFailures: (int) $row['backendFailures'], passwordSprays: (int) $row['passwordSprays'], pathProbes: (int) $row['pathProbes'],
            blockedAttempts: (int) $row['blockedAttempts'], frontendAbuseEvents: (int) $row['frontendAbuseEvents'], dangerousUploadAttempts: (int) $row['dangerousUploadAttempts'],
            automaticBlocks: (int) $row['automaticBlocks'], riskScore: (int) $row['riskScore'], lastReason: (string) ($row['lastReason'] ?? ''),
            targetedUsernames: is_array($list) ? array_values(array_map('strval', array_slice($list, 0, 20))) : [],
            probeSignatures: is_array($map) ? array_map('intval', array_slice($map, 0, 20, true)) : [],
        );
    }
}
