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

/**
 * Read/write access to tl_secsuite_ip_block. Fail-safe throughout: a database
 * problem in the protection layer must never break a legitimate backend login,
 * so writes are best-effort and reads return empty / null.
 *
 * Enforcement reads (`enforcedBlockFor`) are kept as cheap as possible — one
 * indexed lookup by exact IP plus, only when network blocks exist, a small scan
 * of active network rows (#37).
 */
final class IpBlockRepository
{
    private const TABLE = 'tl_secsuite_ip_block';

    /** How far back expired/lifted blocks still count toward escalation. */
    private const ESCALATION_LOOKBACK_DAYS = 30;

    private ?bool $available = null;

    /** @var list<IpBlockRecord>|null in-request memo of active network blocks */
    private ?array $networkBlocks = null;

    public function __construct(
        private readonly Connection $connection,
        private readonly Clock $clock,
        private readonly IpMatcher $matcher,
        private readonly ?LoggerInterface $logger = null,
    ) {
    }

    /**
     * The block currently enforced against this IP (exact block, or an active
     * network block that contains it), or null.
     */
    public function enforcedBlockFor(string $ip): ?IpBlockRecord
    {
        $candidates = $this->matchingBlocks($ip);

        foreach ($candidates as $candidate) {
            if ($candidate->isManual()) {
                return $candidate;
            }
        }

        return $candidates[0] ?? null;
    }

    /**
     * Every currently enforced block (exact-IP and CIDR, manual and automatic) that matches the
     * address. Read-only: it never records a hit, so the admin diagnostic can use the very same
     * lookup that enforcement uses without disturbing the counters.
     *
     * @return list<IpBlockRecord>
     */
    public function matchingBlocks(string $ip): array
    {
        if (!$this->isAvailable()) {
            return [];
        }

        $ip = ClientIpResolver::canonicalise($ip);

        if (null === $ip) {
            return [];
        }

        $now = $this->clock->now()->getTimestamp();

        try {
            $row = $this->connection->fetchAssociative(
                'SELECT * FROM '.self::TABLE
                ." WHERE ip = :ip AND scope = 'ip' AND status = 'active'"
                .' ORDER BY id DESC LIMIT 1',
                ['ip' => $ip],
            );

            $candidates = [];

            if (false !== $row) {
                $record = IpBlockRecord::fromRow($row);

                if ($record->isEnforced($now)) {
                    $candidates[] = $record;
                }
            }

            foreach ($this->activeNetworkBlocks() as $network) {
                if ($network->isEnforced($now) && null !== $network->cidr && $this->matcher->matches($ip, $network->cidr)) {
                    $candidates[] = $network;
                }
            }

            return $candidates;
        } catch (\Throwable $e) {
            $this->fail('matchingBlocks', $e);
        }

        return [];
    }

    /**
     * Increment the flood-safe counters on a block for a request that was
     * rejected while it was in force. No security-event row is written here (#36).
     */
    public function registerRejectedHit(int $blockId): void
    {
        if ($blockId <= 0 || !$this->isAvailable()) {
            return;
        }

        $now = $this->clock->now()->getTimestamp();

        try {
            $this->connection->executeStatement(
                'UPDATE '.self::TABLE.' SET hitCount = hitCount + 1, lastActivityAt = :now, tstamp = :now WHERE id = :id',
                ['now' => $now, 'id' => $blockId],
            );
        } catch (\Throwable $e) {
            $this->fail('registerRejectedHit', $e);
        }
    }

    /**
     * Create (or refresh) an automatic block for an exact IP. If an active block
     * already exists it is extended and its counters merged rather than a
     * duplicate row inserted (#47).
     */
    public function autoBlock(string $ip, string $ruleKey, string $reason, ?string $username, int $durationSeconds, int $attemptCount, int $priorAutoBlocks, bool $attackMode): ?BlockOutcome
    {
        return $this->createOrExtend($ip, null, 'ip', $ruleKey, $reason, 'auto', null, $username, $durationSeconds, $attemptCount, $priorAutoBlocks, $attackMode);
    }

    /**
     * Create (or refresh) a manual block for an exact IP or a CIDR network.
     * `$durationSeconds <= 0` makes it permanent.
     */
    public function manualBlock(string $target, string $reason, string $actor, int $durationSeconds): ?BlockOutcome
    {
        $target = $this->matcher->canonicalise($target);

        if (null === $target) {
            return null;
        }

        $isNetwork = $this->matcher->isNetwork($target);
        $ip = $isNetwork ? explode('/', $target, 2)[0] : $target;

        return $this->createOrExtend(
            $ip,
            $isNetwork ? $target : null,
            $isNetwork ? 'network' : 'ip',
            IpBlockRecord::RULE_MANUAL,
            $reason,
            'manual',
            $actor,
            null,
            $durationSeconds,
            0,
            0,
            false,
        );
    }

    public function lift(int $id, string $actor, string $reason): ?IpBlockRecord
    {
        $record = $this->find($id);

        if (null === $record || !$this->isAvailable()) {
            return $record;
        }

        $now = $this->clock->now()->getTimestamp();

        try {
            $this->connection->update(self::TABLE, [
                'status' => IpBlockRecord::STATUS_LIFTED,
                'liftedAt' => $now,
                'liftedBy' => mb_substr($actor, 0, 64),
                'liftReason' => mb_substr($reason, 0, 255),
                'tstamp' => $now,
            ], ['id' => $id]);
            $this->networkBlocks = null;
        } catch (\Throwable $e) {
            $this->fail('lift', $e);
        }

        return $record;
    }

    public function find(int $id): ?IpBlockRecord
    {
        if (!$this->isAvailable()) {
            return null;
        }

        try {
            $row = $this->connection->fetchAssociative('SELECT * FROM '.self::TABLE.' WHERE id = :id', ['id' => $id]);
        } catch (\Throwable $e) {
            $this->fail('find', $e);

            return null;
        }

        return false === $row ? null : IpBlockRecord::fromRow($row);
    }

    /**
     * How many automatic blocks this IP already has on record within the bounded
     * escalation lookback (any status). Drives the escalation tier (#24).
     */
    public function priorAutoBlockCount(string $ip): int
    {
        if (!$this->isAvailable()) {
            return 0;
        }

        $since = $this->clock->now()->modify('-'.self::ESCALATION_LOOKBACK_DAYS.' days')->getTimestamp();

        try {
            return (int) $this->connection->fetchOne(
                'SELECT COUNT(*) FROM '.self::TABLE." WHERE ip = :ip AND source = 'auto' AND createdAt >= :since",
                ['ip' => $ip, 'since' => $since],
            );
        } catch (\Throwable $e) {
            $this->fail('priorAutoBlockCount', $e);

            return 0;
        }
    }

    /**
     * @return list<IpBlockRecord>
     */
    public function activeBlocks(int $limit = 200): array
    {
        return $this->query("status = 'active'", [], 'createdAt DESC', $limit);
    }

    /**
     * @return list<IpBlockRecord>
     */
    public function recentBlocks(\DateTimeImmutable $since, int $limit = 50): array
    {
        return $this->query('createdAt >= :since', ['since' => $since->getTimestamp()], 'createdAt DESC', $limit);
    }

    public function countCreatedSince(\DateTimeImmutable $since): int
    {
        if (!$this->isAvailable()) {
            return 0;
        }

        try {
            return (int) $this->connection->fetchOne(
                'SELECT COUNT(*) FROM '.self::TABLE.' WHERE createdAt >= :since',
                ['since' => $since->getTimestamp()],
            );
        } catch (\Throwable $e) {
            $this->fail('countCreatedSince', $e);

            return 0;
        }
    }

    public function countActive(): int
    {
        if (!$this->isAvailable()) {
            return 0;
        }

        $now = $this->clock->now()->getTimestamp();

        try {
            return (int) $this->connection->fetchOne(
                'SELECT COUNT(*) FROM '.self::TABLE." WHERE status = 'active' AND (expiresAt IS NULL OR expiresAt > :now)",
                ['now' => $now],
            );
        } catch (\Throwable $e) {
            $this->fail('countActive', $e);

            return 0;
        }
    }

    /**
     * Sweep blocks whose term has passed to `status = expired`. Enforcement
     * already ignores them; this just keeps the table honest. Returns the count.
     */
    public function expireStale(): int
    {
        if (!$this->isAvailable()) {
            return 0;
        }

        $now = $this->clock->now()->getTimestamp();

        try {
            $n = $this->connection->executeStatement(
                'UPDATE '.self::TABLE." SET status = 'expired', tstamp = :now"
                ." WHERE status = 'active' AND expiresAt IS NOT NULL AND expiresAt <= :now",
                ['now' => $now],
            );
            $this->networkBlocks = null;

            return (int) $n;
        } catch (\Throwable $e) {
            $this->fail('expireStale', $e);

            return 0;
        }
    }

    /**
     * Remove finished blocks older than the cutoff, keeping a bounded window for
     * escalation and reporting.
     */
    public function purgeOlderThan(\DateTimeImmutable $cutoff): int
    {
        if (!$this->isAvailable()) {
            return 0;
        }

        try {
            return (int) $this->connection->executeStatement(
                'DELETE FROM '.self::TABLE." WHERE status <> 'active' AND createdAt < :cutoff",
                ['cutoff' => $cutoff->getTimestamp()],
            );
        } catch (\Throwable $e) {
            $this->fail('purgeOlderThan', $e);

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

    // ---- internals ---------------------------------------------------------

    private function createOrExtend(string $ip, ?string $cidr, string $scope, string $ruleKey, string $reason, string $source, ?string $actor, ?string $username, int $durationSeconds, int $attemptCount, int $priorAutoBlocks, bool $attackMode): ?BlockOutcome
    {
        if (!$this->isAvailable() || '' === $ip) {
            return null;
        }

        $now = $this->clock->now()->getTimestamp();
        $expiresAt = $durationSeconds > 0 ? $now + $durationSeconds : null;

        try {
            $existing = $this->connection->fetchAssociative(
                'SELECT * FROM '.self::TABLE
                .' WHERE ip = :ip AND scope = :scope AND status = :active'
                .' ORDER BY id DESC LIMIT 1',
                ['ip' => $ip, 'scope' => $scope, 'active' => IpBlockRecord::STATUS_ACTIVE],
            );

            if (false !== $existing) {
                $id = (int) $existing['id'];
                $currentExpiry = null !== ($existing['expiresAt'] ?? null) ? (int) $existing['expiresAt'] : null;

                // Keep whichever is stronger: a permanent block wins; otherwise the later expiry.
                $newExpiry = match (true) {
                    null === $expiresAt, null === $currentExpiry => null,
                    default => max($currentExpiry, $expiresAt),
                };

                // A manual decision is never downgraded to an automatic one, and a manual block placed over
                // an automatic one becomes manual (so trust cannot bypass it).
                $manual = 'manual' === $source || 'manual' === ($existing['source'] ?? '');
                $source = $manual ? 'manual' : $source;
                $ruleKey = $manual ? IpBlockRecord::RULE_MANUAL : $ruleKey;
                $actor = 'manual' === $source ? ($actor ?? ($existing['actor'] ?? null)) : $actor;

                $this->connection->executeStatement(
                    'UPDATE '.self::TABLE.' SET source = :source, actor = :actor, expiresAt = :exp, reason = :reason, ruleKey = :rule,'
                    .' attemptCount = :attempts, priorAutoBlocks = :prior,'
                    .' attackModeAtCreation = :am, lastActivityAt = :now, tstamp = :now WHERE id = :id',
                    [
                        'source' => $source,
                        'actor' => null !== $actor ? mb_substr((string) $actor, 0, 64) : null,
                        'exp' => $newExpiry,
                        'reason' => mb_substr($reason, 0, 255),
                        'rule' => $ruleKey,
                        'attempts' => max((int) ($existing['attemptCount'] ?? 0), $attemptCount),
                        'prior' => $priorAutoBlocks,
                        'am' => $attackMode ? 1 : 0,
                        'now' => $now,
                        'id' => $id,
                    ],
                );
                $this->networkBlocks = null;
                $extended = $this->find($id);

                return null !== $extended ? new BlockOutcome($extended, false) : null;
            }

            $this->connection->insert(self::TABLE, [
                'tstamp' => $now,
                'ip' => mb_substr($ip, 0, 45),
                'cidr' => null !== $cidr ? mb_substr($cidr, 0, 64) : null,
                'scope' => $scope,
                'ruleKey' => $ruleKey,
                'reason' => mb_substr($reason, 0, 255),
                'source' => $source,
                'actor' => null !== $actor ? mb_substr($actor, 0, 64) : null,
                'username' => null !== $username ? mb_substr($username, 0, 128) : null,
                'attackModeAtCreation' => $attackMode ? 1 : 0,
                'status' => IpBlockRecord::STATUS_ACTIVE,
                'createdAt' => $now,
                'expiresAt' => $expiresAt,
                'lastActivityAt' => $now,
                'attemptCount' => max(0, $attemptCount),
                'hitCount' => 0,
                'priorAutoBlocks' => max(0, $priorAutoBlocks),
            ]);
            $this->networkBlocks = null;
            $created = $this->find((int) $this->connection->lastInsertId());

            return null !== $created ? new BlockOutcome($created, true) : null;
        } catch (\Throwable $e) {
            $this->fail('createOrExtend', $e);

            return null;
        }
    }

    /**
     * @return list<IpBlockRecord>
     */
    private function activeNetworkBlocks(): array
    {
        if (null !== $this->networkBlocks) {
            return $this->networkBlocks;
        }

        return $this->networkBlocks = $this->query("scope = 'network' AND status = 'active'", [], 'id DESC', 100);
    }

    /**
     * @param array<string, scalar> $params
     *
     * @return list<IpBlockRecord>
     */
    private function query(string $where, array $params, string $order, int $limit): array
    {
        if (!$this->isAvailable()) {
            return [];
        }

        try {
            $rows = $this->connection->fetchAllAssociative(
                'SELECT * FROM '.self::TABLE.' WHERE '.$where.' ORDER BY '.$order.' LIMIT '.max(1, min($limit, 500)),
                $params,
            );
        } catch (\Throwable $e) {
            $this->fail('query', $e);

            return [];
        }

        return array_map([IpBlockRecord::class, 'fromRow'], $rows);
    }

    private function fail(string $operation, \Throwable $e): void
    {
        $this->logger?->warning('Security Suite IP block store failed; login was not affected.', [
            'operation' => $operation,
            'message' => $e->getMessage(),
        ]);
    }
}
