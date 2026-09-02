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
use Vtinnovations\ContaoSecuritySuite\Enum\EventType;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Persistence\EventCriteria;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FrozenClock;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

final class EventQueryTest extends TestCase
{
    private Connection $connection;
    private FrozenClock $clock;
    private SecurityEventRepository $repository;

    protected function setUp(): void
    {
        $this->connection = SqliteDatabase::create();
        $this->clock = new FrozenClock(new \DateTimeImmutable('2026-08-29 12:00:00'));
        $this->repository = new SecurityEventRepository($this->connection, $this->clock);

        for ($n = 0; $n < 30; ++$n) {
            $this->clock->set('+7 minutes');
            $this->repository->recordFailedBackendLogin('user'.($n % 3), null, false, false, '203.0.113.'.($n % 5), null, null);
        }
        $this->repository->recordSuccessfulBackendLogin('admin', 1, true, '10.0.0.1', null, null);
        $this->repository->recordEvent(EventType::ScanCompleted, Severity::Info, 'info', 'scan', 'Scan completed');
    }

    private function now(): \DateTimeImmutable
    {
        return $this->clock->now();
    }

    public function testPaginationSlicesTheResultSet(): void
    {
        $criteria = EventCriteria::fromRequest(['range' => 'all'], $this->now());

        $page1 = $this->repository->paginate($criteria);
        self::assertGreaterThan($criteria->perPage, $page1->total);
        self::assertCount($criteria->perPage, $page1->items);
        self::assertTrue($page1->hasNext());

        $page2 = $this->repository->paginate($criteria->withPage(2));
        self::assertSame(2, $page2->page);
        self::assertNotEquals($page1->items[0]->id, $page2->items[0]->id);
    }

    public function testFamilyFilterSelectsOnlyMatchingEventTypes(): void
    {
        $auth = $this->repository->paginate(EventCriteria::fromRequest(['range' => 'all', 'family' => 'authentication'], $this->now()));
        $scan = $this->repository->paginate(EventCriteria::fromRequest(['range' => 'all', 'family' => 'scan'], $this->now()));

        self::assertSame(1, $scan->total);
        self::assertGreaterThan(1, $auth->total);
        foreach ($auth->items as $event) {
            self::assertSame('authentication', $event->type->family());
        }
    }

    public function testUsernameAndOutcomeFiltersCombine(): void
    {
        $criteria = EventCriteria::fromRequest(['range' => 'all', 'username' => 'user1', 'outcome' => 'failure'], $this->now());
        $page = $this->repository->paginate($criteria);

        self::assertGreaterThan(0, $page->total);
        foreach ($page->items as $event) {
            self::assertSame('user1', $event->username);
            self::assertSame('failure', $event->outcome);
        }
    }

    public function testStreamReturnsEveryMatchingRowForExport(): void
    {
        $criteria = EventCriteria::fromRequest(['range' => 'all', 'family' => 'authentication'], $this->now());

        $streamed = iterator_to_array($this->repository->stream($criteria, 1000));
        $paged = $this->repository->paginate($criteria);

        self::assertCount($paged->total, $streamed);
    }

    public function testCustomRangeIsBoundedByFromAndTo(): void
    {
        $criteria = EventCriteria::fromRequest(
            ['range' => 'custom', 'from' => '2026-08-29', 'to' => '2026-08-29'],
            $this->now(),
        );

        self::assertSame('custom', $criteria->range);
        self::assertNotNull($criteria->from);
        self::assertNotNull($criteria->to);
        self::assertGreaterThan(0, $this->repository->paginate($criteria)->total);
    }

    public function testRetentionPurgeStillProtectsRecentRows(): void
    {
        $before = (int) $this->connection->fetchOne('SELECT COUNT(*) FROM tl_secsuite_event');
        $this->repository->purgeOlderThan($this->now()->modify('-1 year'));

        self::assertSame($before, (int) $this->connection->fetchOne('SELECT COUNT(*) FROM tl_secsuite_event'));
    }
}
