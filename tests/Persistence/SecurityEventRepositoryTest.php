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

namespace Vtinnovations\ContaoSecuritySuite\Tests\Persistence;

use Doctrine\DBAL\Connection;
use PHPUnit\Framework\TestCase;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FrozenClock;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

final class SecurityEventRepositoryTest extends TestCase
{
    private Connection $connection;
    private FrozenClock $clock;
    private SecurityEventRepository $repository;

    protected function setUp(): void
    {
        $this->connection = SqliteDatabase::create();
        $this->clock = new FrozenClock(new \DateTimeImmutable('2026-08-29 12:00:00'));
        $this->repository = new SecurityEventRepository($this->connection, $this->clock);
    }

    public function testRepeatedIdenticalFailuresAggregateOntoOneRowWithinTheHour(): void
    {
        for ($i = 0; $i < 20; ++$i) {
            $this->clock->set('+2 minutes');
            $this->repository->recordFailedBackendLogin('admin', null, false, false, '203.0.113.9', 'curl/8', 'contao_backend');
        }

        self::assertSame(1, (int) $this->connection->fetchOne('SELECT COUNT(*) FROM tl_secsuite_event'));
        self::assertSame(20, (int) $this->connection->fetchOne('SELECT occurrences FROM tl_secsuite_event'));
        self::assertSame(20, $this->repository->countFailedLoginsSince($this->clock->now()->modify('-1 day')));
    }

    public function testDifferentSignaturesCreateSeparateRows(): void
    {
        $this->repository->recordFailedBackendLogin('admin', null, false, false, '203.0.113.9', null, null);
        $this->repository->recordFailedBackendLogin('admin', null, false, false, '198.51.100.1', null, null);
        $this->repository->recordFailedBackendLogin('editor', null, false, false, '203.0.113.9', null, null);

        self::assertSame(3, (int) $this->connection->fetchOne('SELECT COUNT(*) FROM tl_secsuite_event'));
    }

    public function testFailuresMoreThanAnHourApartDoNotAggregate(): void
    {
        $this->repository->recordFailedBackendLogin('admin', null, false, false, '203.0.113.9', null, null);
        $this->clock->set('+2 hours');
        $this->repository->recordFailedBackendLogin('admin', null, false, false, '203.0.113.9', null, null);

        self::assertSame(2, (int) $this->connection->fetchOne('SELECT COUNT(*) FROM tl_secsuite_event'));
    }

    public function testSuccessfulLoginsAreNeverAggregated(): void
    {
        $this->repository->recordSuccessfulBackendLogin('admin', 1, true, '203.0.113.9', null, null);
        $this->repository->recordSuccessfulBackendLogin('admin', 1, true, '203.0.113.9', null, null);

        self::assertSame(2, $this->repository->countSuccessfulLoginsSince($this->clock->now()->modify('-1 day')));
    }

    public function testTopTargetedUsernamesReflectsAggregatedAttempts(): void
    {
        foreach ([['admin', '1.1.1.1', 4], ['admin', '2.2.2.2', 3], ['root', '1.1.1.1', 2]] as [$user, $ip, $count]) {
            for ($i = 0; $i < $count; ++$i) {
                $this->clock->set('+1 minute');
                $this->repository->recordFailedBackendLogin($user, null, false, false, $ip, null, null);
            }
        }

        $top = $this->repository->topTargetedUsernames($this->clock->now()->modify('-1 day'), 5);

        self::assertSame('admin', $top[0]['username']);
        self::assertSame(7, $top[0]['attempts']);
        self::assertSame(2, $top[0]['distinctIps']);
        self::assertSame('root', $top[1]['username']);
    }

    public function testFailedLoginBucketsDistributeByStartHour(): void
    {
        $base = new \DateTimeImmutable('2026-08-29 00:00:00');

        $this->clock->at('2026-08-29 01:30:00');
        $this->repository->recordFailedBackendLogin('a', null, false, false, '1.1.1.1', null, null);

        $this->clock->at('2026-08-29 05:15:00');
        $this->repository->recordFailedBackendLogin('b', null, false, false, '2.2.2.2', null, null);
        $this->repository->recordFailedBackendLogin('b', null, false, false, '2.2.2.2', null, null);

        $buckets = $this->repository->failedLoginBuckets($base, $base->modify('+24 hours'), 3600);

        self::assertCount(24, $buckets);
        self::assertSame(1, $buckets[1]);
        self::assertSame(2, $buckets[5]);
        self::assertSame(0, $buckets[0]);
    }

    public function testPurgeRemovesOnlyEventsOlderThanTheCutoff(): void
    {
        $this->clock->at('2026-05-01 10:00:00');
        $this->repository->recordFailedBackendLogin('old', null, false, false, '1.1.1.1', null, null);

        $this->clock->at('2026-08-29 10:00:00');
        $this->repository->recordFailedBackendLogin('new', null, false, false, '2.2.2.2', null, null);

        $deleted = $this->repository->purgeOlderThan(new \DateTimeImmutable('2026-06-01 00:00:00'));

        self::assertSame(1, $deleted);
        self::assertSame(1, (int) $this->connection->fetchOne('SELECT COUNT(*) FROM tl_secsuite_event'));
        self::assertSame('new', $this->connection->fetchOne('SELECT username FROM tl_secsuite_event'));
    }

    public function testFailsSafeWhenTheTableIsMissing(): void
    {
        $bare = SqliteDatabase::create();
        $bare->executeStatement('DROP TABLE tl_secsuite_event');
        $repository = new SecurityEventRepository($bare, $this->clock);

        // No exception, no effect.
        $repository->recordFailedBackendLogin('admin', null, false, false, '1.1.1.1', null, null);
        self::assertSame(0, $repository->countFailedLoginsSince($this->clock->now()->modify('-1 day')));
        self::assertSame([], $repository->recentEvents());
    }
}
