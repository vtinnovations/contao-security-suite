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

use Doctrine\DBAL\ArrayParameterType;
use Doctrine\DBAL\Connection;
use Doctrine\DBAL\Query\QueryBuilder;
use Psr\Log\LoggerInterface;
use Vtinnovations\ContaoSecuritySuite\Clock\Clock;
use Vtinnovations\ContaoSecuritySuite\Enum\EventType;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;

/**
 * Read/write access to persisted security events (tl_secsuite_event).
 *
 * Every method fails safe: a database problem in the Security Suite must never
 * break a legitimate backend login or a dashboard page load. Writes are
 * best-effort and log to the suite's own channel; reads return empty results.
 *
 * Repeated failure signatures (same type + outcome + username + IP) inside a
 * rolling one-hour window are aggregated onto one row (`occurrences`,
 * `lastSeen`) so an automated attack cannot generate unbounded rows.
 */
final class SecurityEventRepository
{
    private const TABLE = 'tl_secsuite_event';
    private const AGGREGATION_WINDOW = 3600;

    private ?bool $available = null;

    public function __construct(
        private readonly Connection $connection,
        private readonly Clock $clock,
        private readonly ?LoggerInterface $logger = null,
    ) {
    }

    public function recordFailedBackendLogin(
        ?string $username,
        ?int $userId,
        bool $targetExists,
        bool $targetIsAdmin,
        ?string $ip,
        ?string $userAgent,
        ?string $context,
    ): void {
        $title = null !== $username && '' !== $username
            ? \sprintf('Failed backend login for username "%s"', $username)
            : 'Failed backend login';

        $this->aggregateOrInsert(
            EventType::LoginFailed,
            Severity::Warning,
            'failure',
            'backend_firewall',
            $title,
            [
                'username' => $username,
                'userId' => $userId,
                'targetExists' => $targetExists,
                'targetIsAdmin' => $targetIsAdmin,
                'ip' => $ip,
                'userAgent' => $this->trim($userAgent, 255),
                'context' => $this->trim($context, 128),
            ],
        );
    }

    public function recordSuccessfulBackendLogin(
        string $username,
        int $userId,
        bool $isAdmin,
        ?string $ip,
        ?string $userAgent,
        ?string $context,
    ): void {
        // Successful logins are rare and each is individually interesting, so
        // they are never aggregated.
        $now = $this->clock->now()->getTimestamp();

        $this->write(static function (Connection $c) use ($username, $userId, $isAdmin, $ip, $userAgent, $context, $now): void {
            $c->insert(self::TABLE, [
                'tstamp' => $now,
                'eventType' => EventType::LoginSucceeded->value,
                'severity' => Severity::Success->value,
                'outcome' => 'success',
                'source' => 'backend_firewall',
                'firstSeen' => $now,
                'lastSeen' => $now,
                'occurrences' => 1,
                'username' => $username,
                'userId' => $userId,
                'targetExists' => true,
                'targetIsAdmin' => $isAdmin,
                'ip' => $ip,
                'userAgent' => $userAgent,
                'context' => $context,
                'title' => \sprintf('Backend login: %s', $username),
                'scanId' => null,
                'metadata' => null,
            ]);
        });
    }

    /**
     * Records a non-login event (scan lifecycle, finding transition). Never
     * aggregated.
     *
     * @param array<string, scalar|null> $metadata
     */
    public function recordEvent(
        EventType $type,
        Severity $severity,
        string $outcome,
        string $source,
        string $title,
        array $metadata = [],
        ?int $scanId = null,
    ): void {
        $now = $this->clock->now()->getTimestamp();
        $json = [] === $metadata ? null : json_encode($metadata, JSON_UNESCAPED_SLASHES);

        $this->write(static function (Connection $c) use ($type, $severity, $outcome, $source, $title, $json, $scanId, $now): void {
            $c->insert(self::TABLE, [
                'tstamp' => $now,
                'eventType' => $type->value,
                'severity' => $severity->value,
                'outcome' => $outcome,
                'source' => $source,
                'firstSeen' => $now,
                'lastSeen' => $now,
                'occurrences' => 1,
                'username' => null,
                'userId' => null,
                'targetExists' => false,
                'targetIsAdmin' => false,
                'ip' => null,
                'userAgent' => null,
                'context' => null,
                'title' => mb_substr($title, 0, 255),
                'scanId' => $scanId,
                'metadata' => $json,
            ]);
        });
    }

    /**
     * Record an Active Protection event, aggregated by (type, source IP) inside a
     * rolling one-hour window so a flood of rejected requests cannot generate
     * unbounded rows (#36). Repeated occurrences bump `occurrences` / `lastSeen`.
     *
     * @param array<string, scalar|null> $metadata never a credential
     */
    public function recordProtectionEvent(EventType $type, Severity $severity, ?string $ip, ?string $username, string $title, array $metadata = []): void
    {
        $now = $this->clock->now()->getTimestamp();
        $windowStart = $now - self::AGGREGATION_WINDOW;
        $json = [] === $metadata ? null : json_encode($metadata, JSON_UNESCAPED_SLASHES);

        $this->write(function (Connection $c) use ($type, $severity, $ip, $username, $title, $json, $now, $windowStart): void {
            $qb = $c->createQueryBuilder()
                ->select('id')
                ->from(self::TABLE)
                ->where('eventType = :type')
                ->andWhere('lastSeen >= :windowStart')
                ->setParameter('type', $type->value)
                ->setParameter('windowStart', $windowStart)
                ->orderBy('lastSeen', 'DESC')
                ->setMaxResults(1);

            if (null === $ip) {
                $qb->andWhere('ip IS NULL');
            } else {
                $qb->andWhere('ip = :ip')->setParameter('ip', $ip);
            }

            $existingId = $qb->executeQuery()->fetchOne();

            if (false !== $existingId) {
                $c->executeStatement(
                    'UPDATE '.self::TABLE.' SET occurrences = occurrences + 1, lastSeen = :now, tstamp = :now WHERE id = :id',
                    ['now' => $now, 'id' => (int) $existingId],
                );

                return;
            }

            $c->insert(self::TABLE, [
                'tstamp' => $now,
                'eventType' => $type->value,
                'severity' => $severity->value,
                'outcome' => 'info',
                'source' => 'active_protection',
                'firstSeen' => $now,
                'lastSeen' => $now,
                'occurrences' => 1,
                'username' => $this->trim($username, 128),
                'userId' => null,
                'targetExists' => false,
                'targetIsAdmin' => false,
                'ip' => $ip,
                'userAgent' => null,
                'context' => null,
                'title' => mb_substr($title, 0, 255),
                'scanId' => null,
                'metadata' => $json,
            ]);
        });
    }

    public function countEventsSince(\DateTimeImmutable $since): int
    {
        return $this->readInt(
            'SELECT COALESCE(SUM(occurrences), 0) FROM '.self::TABLE.' WHERE lastSeen >= :since',
            ['since' => $since->getTimestamp()],
        );
    }

    public function countTypeSince(EventType $type, \DateTimeImmutable $since): int
    {
        return $this->readInt('SELECT COALESCE(SUM(occurrences), 0) FROM '.self::TABLE.' WHERE eventType = :type AND lastSeen >= :since', ['type' => $type->value, 'since' => $since->getTimestamp()]);
    }

    public function countFailedLoginsSince(\DateTimeImmutable $since): int
    {
        return $this->readInt(
            'SELECT COALESCE(SUM(occurrences), 0) FROM '.self::TABLE
            .' WHERE eventType = :t AND outcome = :o AND lastSeen >= :since',
            ['t' => EventType::LoginFailed->value, 'o' => 'failure', 'since' => $since->getTimestamp()],
        );
    }

    public function countSuccessfulLoginsSince(\DateTimeImmutable $since): int
    {
        return $this->readInt(
            'SELECT COUNT(*) FROM '.self::TABLE
            .' WHERE eventType = :t AND outcome = :o AND lastSeen >= :since',
            ['t' => EventType::LoginSucceeded->value, 'o' => 'success', 'since' => $since->getTimestamp()],
        );
    }

    /**
     * Failed-login occurrences distributed into fixed-width time buckets.
     *
     * @return list<int> one count per bucket, oldest first; length = ceil((to-from)/bucketSeconds)
     */
    public function failedLoginBuckets(\DateTimeImmutable $from, \DateTimeImmutable $to, int $bucketSeconds): array
    {
        $fromTs = $from->getTimestamp();
        $toTs = $to->getTimestamp();
        $count = max(1, (int) ceil(($toTs - $fromTs) / $bucketSeconds));
        $buckets = array_fill(0, $count, 0);

        if (!$this->isAvailable()) {
            return $buckets;
        }

        try {
            $rows = $this->connection->fetchAllAssociative(
                'SELECT firstSeen, occurrences FROM '.self::TABLE
                .' WHERE eventType = :t AND outcome = :o AND firstSeen >= :from AND firstSeen < :to',
                ['t' => EventType::LoginFailed->value, 'o' => 'failure', 'from' => $fromTs, 'to' => $toTs],
            );
        } catch (\Throwable $e) {
            $this->fail('failedLoginBuckets', $e);

            return $buckets;
        }

        foreach ($rows as $row) {
            $index = (int) (((int) $row['firstSeen'] - $fromTs) / $bucketSeconds);

            if ($index >= 0 && $index < $count) {
                $buckets[$index] += (int) $row['occurrences'];
            }
        }

        return $buckets;
    }

    public function countSuccessfulLoginsBetween(\DateTimeImmutable $from, \DateTimeImmutable $to): int
    {
        return $this->readInt(
            'SELECT COUNT(*) FROM '.self::TABLE
            .' WHERE eventType = :t AND outcome = :o AND lastSeen >= :from AND lastSeen < :to',
            ['t' => EventType::LoginSucceeded->value, 'o' => 'success', 'from' => $from->getTimestamp(), 'to' => $to->getTimestamp()],
        );
    }

    public function countFailedLoginsBetween(\DateTimeImmutable $from, \DateTimeImmutable $to): int
    {
        return $this->readInt(
            'SELECT COALESCE(SUM(occurrences), 0) FROM '.self::TABLE
            .' WHERE eventType = :t AND outcome = :o AND lastSeen >= :from AND lastSeen < :to',
            ['t' => EventType::LoginFailed->value, 'o' => 'failure', 'from' => $from->getTimestamp(), 'to' => $to->getTimestamp()],
        );
    }

    public function countEventsBetween(\DateTimeImmutable $from, \DateTimeImmutable $to): int
    {
        return $this->readInt(
            'SELECT COALESCE(SUM(occurrences), 0) FROM '.self::TABLE.' WHERE lastSeen >= :from AND lastSeen < :to',
            ['from' => $from->getTimestamp(), 'to' => $to->getTimestamp()],
        );
    }

    /**
     * Events belonging to one scan (by scanId), newest first.
     *
     * @return list<EventRecord>
     */
    public function forScan(int $scanId): array
    {
        if (!$this->isAvailable() || $scanId <= 0) {
            return [];
        }

        try {
            $rows = $this->connection->fetchAllAssociative(
                'SELECT * FROM '.self::TABLE.' WHERE scanId = :id ORDER BY lastSeen DESC, id DESC LIMIT 500',
                ['id' => $scanId],
            );
        } catch (\Throwable $e) {
            $this->fail('forScan', $e);

            return [];
        }

        return array_map(EventRecord::fromRow(...), $rows);
    }

    /**
     * Number of failed backend logins in a window, optionally constrained to one
     * username and/or one source IP. Used by the success-after-failures
     * correlation and the login-intelligence rules.
     */
    public function countFailedLogins(?string $username, ?string $ip, \DateTimeImmutable $from, ?\DateTimeImmutable $to = null): int
    {
        if (!$this->isAvailable()) {
            return 0;
        }

        $sql = 'SELECT COALESCE(SUM(occurrences), 0) FROM '.self::TABLE
            .' WHERE eventType = :t AND outcome = :o AND lastSeen >= :from';
        $params = ['t' => EventType::LoginFailed->value, 'o' => 'failure', 'from' => $from->getTimestamp()];

        if (null !== $to) {
            $sql .= ' AND lastSeen < :to';
            $params['to'] = $to->getTimestamp();
        }

        if (null !== $username) {
            $sql .= ' AND LOWER(username) = LOWER(:username)';
            $params['username'] = $username;
        }

        if (null !== $ip) {
            $sql .= ' AND ip = :ip';
            $params['ip'] = $ip;
        }

        return $this->readInt($sql, $params);
    }

    /**
     * Distinct usernames that failed backend logins from one source IP since a
     * moment — the password-spraying signal.
     */
    public function distinctUsernamesFromIp(string $ip, \DateTimeImmutable $from): int
    {
        if (!$this->isAvailable()) {
            return 0;
        }

        return $this->readInt(
            'SELECT COUNT(DISTINCT LOWER(username)) FROM '.self::TABLE
            .' WHERE eventType = :t AND outcome = :o AND ip = :ip AND username IS NOT NULL AND lastSeen >= :from',
            ['t' => EventType::LoginFailed->value, 'o' => 'failure', 'ip' => $ip, 'from' => $from->getTimestamp()],
        );
    }

    /**
     * Successful backend logins since a moment, newest first.
     *
     * @return list<EventRecord>
     */
    public function recentSuccessfulLogins(\DateTimeImmutable $since, int $limit = 15): array
    {
        if (!$this->isAvailable()) {
            return [];
        }

        try {
            $rows = $this->connection->fetchAllAssociative(
                'SELECT * FROM '.self::TABLE
                .' WHERE eventType = :t AND outcome = :o AND lastSeen >= :since ORDER BY lastSeen DESC, id DESC LIMIT '.max(1, $limit),
                ['t' => EventType::LoginSucceeded->value, 'o' => 'success', 'since' => $since->getTimestamp()],
            );
        } catch (\Throwable $e) {
            $this->fail('recentSuccessfulLogins', $e);

            return [];
        }

        return array_map(EventRecord::fromRow(...), $rows);
    }

    /**
     * Distinct source IPs that produced a successful backend login since a
     * moment. Used to flag "success after failures" for an attack source.
     *
     * @return list<string>
     */
    public function successfulLoginIpsSince(\DateTimeImmutable $since): array
    {
        if (!$this->isAvailable()) {
            return [];
        }

        try {
            $rows = $this->connection->fetchFirstColumn(
                'SELECT DISTINCT ip FROM '.self::TABLE
                .' WHERE eventType = :t AND outcome = :o AND ip IS NOT NULL AND lastSeen >= :since',
                ['t' => EventType::LoginSucceeded->value, 'o' => 'success', 'since' => $since->getTimestamp()],
            );
        } catch (\Throwable $e) {
            $this->fail('successfulLoginIpsSince', $e);

            return [];
        }

        return array_values(array_map(strval(...), $rows));
    }

    /**
     * Successful-login counts distributed into fixed-width time buckets.
     *
     * @return list<int>
     */
    public function successfulLoginBuckets(\DateTimeImmutable $from, \DateTimeImmutable $to, int $bucketSeconds): array
    {
        $fromTs = $from->getTimestamp();
        $toTs = $to->getTimestamp();
        $count = max(1, (int) ceil(($toTs - $fromTs) / $bucketSeconds));
        $buckets = array_fill(0, $count, 0);

        if (!$this->isAvailable()) {
            return $buckets;
        }

        try {
            $rows = $this->connection->fetchAllAssociative(
                'SELECT lastSeen FROM '.self::TABLE
                .' WHERE eventType = :t AND outcome = :o AND lastSeen >= :from AND lastSeen < :to',
                ['t' => EventType::LoginSucceeded->value, 'o' => 'success', 'from' => $fromTs, 'to' => $toTs],
            );
        } catch (\Throwable $e) {
            $this->fail('successfulLoginBuckets', $e);

            return $buckets;
        }

        foreach ($rows as $row) {
            $index = (int) (((int) $row['lastSeen'] - $fromTs) / $bucketSeconds);

            if ($index >= 0 && $index < $count) {
                ++$buckets[$index];
            }
        }

        return $buckets;
    }

    /**
     * Full per-username failed-login aggregates for the Login Security screen.
     *
     * @return list<array{username: string, attempts: int, distinctIps: int, userId: int|null, targetExists: bool, targetIsAdmin: bool, firstSeen: int, lastSeen: int}>
     */
    public function usernameAttackRows(\DateTimeImmutable $since): array
    {
        if (!$this->isAvailable()) {
            return [];
        }

        try {
            $rows = $this->connection->fetchAllAssociative(
                'SELECT username,
                        SUM(occurrences) AS attempts,
                        COUNT(DISTINCT ip) AS distinctIps,
                        MAX(userId) AS userId,
                        MAX(targetExists) AS targetExists,
                        MAX(targetIsAdmin) AS targetIsAdmin,
                        MIN(firstSeen) AS firstSeen,
                        MAX(lastSeen) AS lastSeen
                 FROM '.self::TABLE.'
                 WHERE eventType = :t AND outcome = :o AND username IS NOT NULL AND lastSeen >= :since
                 GROUP BY username
                 ORDER BY attempts DESC',
                ['t' => EventType::LoginFailed->value, 'o' => 'failure', 'since' => $since->getTimestamp()],
            );
        } catch (\Throwable $e) {
            $this->fail('usernameAttackRows', $e);

            return [];
        }

        return array_map(static fn (array $r): array => [
            'username' => (string) $r['username'],
            'attempts' => (int) $r['attempts'],
            'distinctIps' => (int) $r['distinctIps'],
            'userId' => null !== $r['userId'] ? (int) $r['userId'] : null,
            'targetExists' => (bool) $r['targetExists'],
            'targetIsAdmin' => (bool) $r['targetIsAdmin'],
            'firstSeen' => (int) $r['firstSeen'],
            'lastSeen' => (int) $r['lastSeen'],
        ], $rows);
    }

    /**
     * Full per-source-IP failed-login aggregates for the Login Security screen.
     *
     * @return list<array{ip: string, attempts: int, distinctUsernames: int, firstSeen: int, lastSeen: int}>
     */
    public function ipAttackRows(\DateTimeImmutable $since): array
    {
        if (!$this->isAvailable()) {
            return [];
        }

        try {
            $rows = $this->connection->fetchAllAssociative(
                'SELECT ip,
                        SUM(occurrences) AS attempts,
                        COUNT(DISTINCT username) AS distinctUsernames,
                        MIN(firstSeen) AS firstSeen,
                        MAX(lastSeen) AS lastSeen
                 FROM '.self::TABLE.'
                 WHERE eventType = :t AND outcome = :o AND ip IS NOT NULL AND lastSeen >= :since
                 GROUP BY ip
                 ORDER BY attempts DESC',
                ['t' => EventType::LoginFailed->value, 'o' => 'failure', 'since' => $since->getTimestamp()],
            );
        } catch (\Throwable $e) {
            $this->fail('ipAttackRows', $e);

            return [];
        }

        return array_map(static fn (array $r): array => [
            'ip' => (string) $r['ip'],
            'attempts' => (int) $r['attempts'],
            'distinctUsernames' => (int) $r['distinctUsernames'],
            'firstSeen' => (int) $r['firstSeen'],
            'lastSeen' => (int) $r['lastSeen'],
        ], $rows);
    }

    /**
     * @return list<array{username: string, attempts: int, userId: int|null, targetExists: bool, targetIsAdmin: bool, distinctIps: int, lastSeen: int}>
     */
    public function topTargetedUsernames(\DateTimeImmutable $since, int $limit = 6): array
    {
        if (!$this->isAvailable()) {
            return [];
        }

        try {
            $rows = $this->connection->fetchAllAssociative(
                'SELECT username,
                        SUM(occurrences) AS attempts,
                        MAX(userId) AS userId,
                        MAX(targetExists) AS targetExists,
                        MAX(targetIsAdmin) AS targetIsAdmin,
                        COUNT(DISTINCT ip) AS distinctIps,
                        MAX(lastSeen) AS lastSeen
                 FROM '.self::TABLE.'
                 WHERE eventType = :t AND outcome = :o AND username IS NOT NULL AND lastSeen >= :since
                 GROUP BY username
                 ORDER BY attempts DESC',
                ['t' => EventType::LoginFailed->value, 'o' => 'failure', 'since' => $since->getTimestamp()],
            );
        } catch (\Throwable $e) {
            $this->fail('topTargetedUsernames', $e);

            return [];
        }

        return array_map(static fn (array $r): array => [
            'username' => (string) $r['username'],
            'attempts' => (int) $r['attempts'],
            'userId' => null !== $r['userId'] ? (int) $r['userId'] : null,
            'targetExists' => (bool) $r['targetExists'],
            'targetIsAdmin' => (bool) $r['targetIsAdmin'],
            'distinctIps' => (int) $r['distinctIps'],
            'lastSeen' => (int) $r['lastSeen'],
        ], \array_slice($rows, 0, $limit));
    }

    /**
     * Clusters of failed logins against one username (for brute-force /
     * credential-stuffing detection).
     *
     * @return list<array{username: string, attempts: int, distinctIps: int, userId: int|null, targetExists: bool, targetIsAdmin: bool, lastSeen: int}>
     */
    public function usernameFailureClusters(\DateTimeImmutable $since, int $minAttempts): array
    {
        $clusters = $this->topTargetedUsernames($since, 50);

        return array_values(array_filter($clusters, static fn (array $c): bool => $c['attempts'] >= $minAttempts));
    }

    /**
     * Source IPs that attempted several distinct usernames (for
     * password-spraying detection).
     *
     * @return list<array{ip: string, attempts: int, distinctUsernames: int, lastSeen: int}>
     */
    public function ipFailureClusters(\DateTimeImmutable $since, int $minUsernames): array
    {
        if (!$this->isAvailable()) {
            return [];
        }

        try {
            $rows = $this->connection->fetchAllAssociative(
                'SELECT ip,
                        SUM(occurrences) AS attempts,
                        COUNT(DISTINCT username) AS distinctUsernames,
                        MAX(lastSeen) AS lastSeen
                 FROM '.self::TABLE.'
                 WHERE eventType = :t AND outcome = :o AND ip IS NOT NULL AND lastSeen >= :since
                 GROUP BY ip
                 ORDER BY distinctUsernames DESC, attempts DESC',
                ['t' => EventType::LoginFailed->value, 'o' => 'failure', 'since' => $since->getTimestamp()],
            );
        } catch (\Throwable $e) {
            $this->fail('ipFailureClusters', $e);

            return [];
        }

        $out = [];

        foreach ($rows as $r) {
            if ((int) $r['distinctUsernames'] < $minUsernames) {
                continue;
            }

            $out[] = [
                'ip' => (string) $r['ip'],
                'attempts' => (int) $r['attempts'],
                'distinctUsernames' => (int) $r['distinctUsernames'],
                'lastSeen' => (int) $r['lastSeen'],
            ];
        }

        return $out;
    }

    /**
     * Ranked attack sources by failed-login volume.
     *
     * @return list<array{ip: string, events: int, distinctUsernames: int, lastSeen: int}>
     */
    public function attackSources(\DateTimeImmutable $since, int $limit = 6): array
    {
        if (!$this->isAvailable()) {
            return [];
        }

        try {
            $rows = $this->connection->fetchAllAssociative(
                'SELECT ip,
                        SUM(occurrences) AS events,
                        COUNT(DISTINCT username) AS distinctUsernames,
                        MAX(lastSeen) AS lastSeen
                 FROM '.self::TABLE.'
                 WHERE eventType = :t AND outcome = :o AND ip IS NOT NULL AND lastSeen >= :since
                 GROUP BY ip
                 ORDER BY events DESC',
                ['t' => EventType::LoginFailed->value, 'o' => 'failure', 'since' => $since->getTimestamp()],
            );
        } catch (\Throwable $e) {
            $this->fail('attackSources', $e);

            return [];
        }

        return array_map(static fn (array $r): array => [
            'ip' => (string) $r['ip'],
            'events' => (int) $r['events'],
            'distinctUsernames' => (int) $r['distinctUsernames'],
            'lastSeen' => (int) $r['lastSeen'],
        ], \array_slice($rows, 0, $limit));
    }

    /**
     * @return list<EventRecord>
     */
    public function recentEvents(int $limit = 12, ?\DateTimeImmutable $since = null): array
    {
        if (!$this->isAvailable()) {
            return [];
        }

        $sql = 'SELECT * FROM '.self::TABLE;
        $params = [];

        if (null !== $since) {
            $sql .= ' WHERE lastSeen >= :since';
            $params['since'] = $since->getTimestamp();
        }

        $sql .= ' ORDER BY lastSeen DESC, id DESC LIMIT '.max(1, $limit);

        try {
            $rows = $this->connection->fetchAllAssociative($sql, $params);
        } catch (\Throwable $e) {
            $this->fail('recentEvents', $e);

            return [];
        }

        return array_map(EventRecord::fromRow(...), $rows);
    }

    public function earliestEventTime(): ?\DateTimeImmutable
    {
        if (!$this->isAvailable()) {
            return null;
        }

        try {
            $min = $this->connection->fetchOne('SELECT MIN(firstSeen) FROM '.self::TABLE);
        } catch (\Throwable $e) {
            $this->fail('earliestEventTime', $e);

            return null;
        }

        if (null === $min || 0 === (int) $min) {
            return null;
        }

        return (new \DateTimeImmutable())->setTimestamp((int) $min);
    }

    public function find(int $id): ?EventRecord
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

        return false === $row ? null : EventRecord::fromRow($row);
    }

    /**
     * Server-side filtered, sorted, paginated event feed for the Events monitor.
     *
     * @return \Vtinnovations\ContaoSecuritySuite\Persistence\ResultPage<EventRecord>
     */
    public function paginate(EventCriteria $criteria): ResultPage
    {
        if (!$this->isAvailable()) {
            return new ResultPage([], 0, $criteria->page, $criteria->perPage);
        }

        try {
            $total = (int) $this->applyCriteria($this->connection->createQueryBuilder(), $criteria)
                ->select('COUNT(*)')
                ->from(self::TABLE)
                ->executeQuery()
                ->fetchOne();

            $rows = $this->applyCriteria($this->connection->createQueryBuilder(), $criteria)
                ->select('*')
                ->from(self::TABLE)
                ->orderBy('lastSeen', 'oldest' === $criteria->sort ? 'ASC' : 'DESC')
                ->addOrderBy('id', 'oldest' === $criteria->sort ? 'ASC' : 'DESC')
                ->setFirstResult(max(0, ($criteria->page - 1) * $criteria->perPage))
                ->setMaxResults($criteria->perPage)
                ->executeQuery()
                ->fetchAllAssociative();
        } catch (\Throwable $e) {
            $this->fail('paginate', $e);

            return new ResultPage([], 0, $criteria->page, $criteria->perPage);
        }

        return new ResultPage(array_map(EventRecord::fromRow(...), $rows), $total, $criteria->page, $criteria->perPage);
    }

    /**
     * Streams every event matching the criteria (newest first), up to a hard
     * safety cap, for CSV export. No pagination — a generator keeps memory flat.
     *
     * @return iterable<EventRecord>
     */
    public function stream(EventCriteria $criteria, int $cap = EventCriteria::EXPORT_CAP): iterable
    {
        if (!$this->isAvailable()) {
            return;
        }

        try {
            $result = $this->applyCriteria($this->connection->createQueryBuilder(), $criteria)
                ->select('*')
                ->from(self::TABLE)
                ->orderBy('lastSeen', 'oldest' === $criteria->sort ? 'ASC' : 'DESC')
                ->addOrderBy('id', 'oldest' === $criteria->sort ? 'ASC' : 'DESC')
                ->setMaxResults(max(1, $cap))
                ->executeQuery();
        } catch (\Throwable $e) {
            $this->fail('stream', $e);

            return;
        }

        while (false !== ($row = $result->fetchAssociative())) {
            yield EventRecord::fromRow($row);
        }
    }

    /**
     * Distinct event-type values present, for deriving the family filter.
     *
     * @return list<string>
     */
    public function distinctEventTypes(): array
    {
        if (!$this->isAvailable()) {
            return [];
        }

        try {
            $rows = $this->connection->fetchFirstColumn('SELECT DISTINCT eventType FROM '.self::TABLE);
        } catch (\Throwable $e) {
            $this->fail('distinctEventTypes', $e);

            return [];
        }

        return array_values(array_map(strval(...), $rows));
    }

    /**
     * Distinct event sources present, for the filter dropdown.
     *
     * @return list<string>
     */
    public function distinctSources(): array
    {
        if (!$this->isAvailable()) {
            return [];
        }

        try {
            $rows = $this->connection->fetchFirstColumn('SELECT DISTINCT source FROM '.self::TABLE.' ORDER BY source');
        } catch (\Throwable $e) {
            $this->fail('distinctSources', $e);

            return [];
        }

        return array_values(array_filter(array_map(strval(...), $rows), static fn (string $s): bool => '' !== $s));
    }

    private function applyCriteria(QueryBuilder $qb, EventCriteria $criteria): QueryBuilder
    {
        if (null !== $criteria->from) {
            $qb->andWhere('lastSeen >= :from')->setParameter('from', $criteria->from->getTimestamp());
        }

        if (null !== $criteria->to) {
            $qb->andWhere('lastSeen <= :to')->setParameter('to', $criteria->to->getTimestamp());
        }

        $types = $criteria->eventTypeColumnValues();
        if ([] !== $types) {
            $qb->andWhere('eventType IN (:types)')->setParameter('types', $types, ArrayParameterType::STRING);
        }

        $severities = $criteria->severityColumnValues();
        if ([] !== $severities) {
            $qb->andWhere('severity IN (:severities)')->setParameter('severities', $severities, ArrayParameterType::STRING);
        }

        if (null !== $criteria->outcome) {
            $qb->andWhere('outcome = :outcome')->setParameter('outcome', $criteria->outcome);
        }

        if (null !== $criteria->username) {
            $qb->andWhere("username LIKE :username ESCAPE '\\'")->setParameter('username', '%'.self::escapeLike($criteria->username).'%');
        }

        if (null !== $criteria->ip) {
            $qb->andWhere("ip LIKE :ip ESCAPE '\\'")->setParameter('ip', '%'.self::escapeLike($criteria->ip).'%');
        }

        if (null !== $criteria->source) {
            $qb->andWhere('source = :source')->setParameter('source', $criteria->source);
        }

        if (null !== $criteria->search) {
            $qb->andWhere("(title LIKE :search ESCAPE '\\' OR username LIKE :search ESCAPE '\\' OR ip LIKE :search ESCAPE '\\')")
                ->setParameter('search', '%'.self::escapeLike($criteria->search).'%');
        }

        return $qb;
    }

    private static function escapeLike(string $value): string
    {
        return str_replace(['\\', '%', '_'], ['\\\\', '\\%', '\\_'], $value);
    }

    public function purgeOlderThan(\DateTimeImmutable $cutoff): int
    {
        if (!$this->isAvailable()) {
            return 0;
        }

        try {
            return (int) $this->connection->executeStatement(
                'DELETE FROM '.self::TABLE.' WHERE lastSeen < :cutoff',
                ['cutoff' => $cutoff->getTimestamp()],
            );
        } catch (\Throwable $e) {
            $this->fail('purgeOlderThan', $e);

            return 0;
        }
    }

    /**
     * @param array{username: string|null, userId: int|null, targetExists: bool, targetIsAdmin: bool, ip: string|null, userAgent: string|null, context: string|null} $fields
     */
    private function aggregateOrInsert(EventType $type, Severity $severity, string $outcome, string $source, string $title, array $fields): void
    {
        $now = $this->clock->now()->getTimestamp();
        $windowStart = $now - self::AGGREGATION_WINDOW;

        $this->write(function (Connection $c) use ($type, $severity, $outcome, $source, $title, $fields, $now, $windowStart): void {
            $qb = $c->createQueryBuilder()
                ->select('id')
                ->from(self::TABLE)
                ->where('eventType = :type')
                ->andWhere('outcome = :outcome')
                ->andWhere('lastSeen >= :windowStart')
                ->setParameter('type', $type->value)
                ->setParameter('outcome', $outcome)
                ->setParameter('windowStart', $windowStart)
                ->orderBy('lastSeen', 'DESC')
                ->setMaxResults(1);

            foreach (['username' => $fields['username'], 'ip' => $fields['ip']] as $column => $value) {
                if (null === $value) {
                    $qb->andWhere($column.' IS NULL');
                } else {
                    $qb->andWhere($column.' = :'.$column)->setParameter($column, $value);
                }
            }

            $existingId = $qb->executeQuery()->fetchOne();

            if (false !== $existingId) {
                $c->executeStatement(
                    'UPDATE '.self::TABLE.' SET occurrences = occurrences + 1, lastSeen = :now, tstamp = :now,'
                    .' userId = :userId, targetExists = :te, targetIsAdmin = :ta, userAgent = :ua, context = :ctx'
                    .' WHERE id = :id',
                    [
                        'now' => $now,
                        'userId' => $fields['userId'],
                        'te' => $fields['targetExists'] ? 1 : 0,
                        'ta' => $fields['targetIsAdmin'] ? 1 : 0,
                        'ua' => $fields['userAgent'],
                        'ctx' => $fields['context'],
                        'id' => (int) $existingId,
                    ],
                );

                return;
            }

            $c->insert(self::TABLE, [
                'tstamp' => $now,
                'eventType' => $type->value,
                'severity' => $severity->value,
                'outcome' => $outcome,
                'source' => $source,
                'firstSeen' => $now,
                'lastSeen' => $now,
                'occurrences' => 1,
                'username' => $fields['username'],
                'userId' => $fields['userId'],
                'targetExists' => $fields['targetExists'] ? 1 : 0,
                'targetIsAdmin' => $fields['targetIsAdmin'] ? 1 : 0,
                'ip' => $fields['ip'],
                'userAgent' => $fields['userAgent'],
                'context' => $fields['context'],
                'title' => mb_substr($title, 0, 255),
                'scanId' => null,
                'metadata' => null,
            ]);
        });
    }

    private function write(\Closure $operation): void
    {
        if (!$this->isAvailable()) {
            return;
        }

        try {
            $operation($this->connection);
        } catch (\Throwable $e) {
            $this->fail('write', $e);
        }
    }

    /**
     * @param array<string, scalar|null> $params
     */
    private function readInt(string $sql, array $params): int
    {
        if (!$this->isAvailable()) {
            return 0;
        }

        try {
            return (int) $this->connection->fetchOne($sql, $params);
        } catch (\Throwable $e) {
            $this->fail('readInt', $e);

            return 0;
        }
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

    private function trim(?string $value, int $length): ?string
    {
        if (null === $value) {
            return null;
        }

        return mb_substr($value, 0, $length);
    }

    private function fail(string $operation, \Throwable $e): void
    {
        $this->logger?->warning('Security Suite event store operation failed.', [
            'operation' => $operation,
            'exception' => $e::class,
            'message' => $e->getMessage(),
        ]);
    }
}
