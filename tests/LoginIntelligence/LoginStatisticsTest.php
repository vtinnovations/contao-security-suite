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

namespace Vtinnovations\ContaoSecuritySuite\Tests\LoginIntelligence;

use Doctrine\DBAL\Connection;
use PHPUnit\Framework\TestCase;
use Vtinnovations\ContaoSecuritySuite\Enum\DashboardRange;
use Vtinnovations\ContaoSecuritySuite\Enum\UsernameClassification;
use Vtinnovations\ContaoSecuritySuite\LoginIntelligence\LoginStatistics;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Security\BackendUserLookup;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FrozenClock;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

final class LoginStatisticsTest extends TestCase
{
    private Connection $connection;
    private FrozenClock $clock;
    private SecurityEventRepository $events;
    private LoginStatistics $statistics;

    protected function setUp(): void
    {
        $this->connection = SqliteDatabase::create();
        $this->clock = new FrozenClock(new \DateTimeImmutable('2026-08-29 12:00:00'));
        $this->events = new SecurityEventRepository($this->connection, $this->clock);
        $this->statistics = new LoginStatistics($this->events, new BackendUserLookup($this->connection), $this->clock);
    }

    public function testFailedLoginWindowsCountOnlyEventsInRange(): void
    {
        $this->clock->at('2026-08-29 10:00:00');
        $this->events->recordFailedBackendLogin('a', null, false, false, '1.1.1.1', null, null); // 2h ago

        $this->clock->at('2026-08-25 10:00:00');
        $this->events->recordFailedBackendLogin('b', null, false, false, '2.2.2.2', null, null); // 4d ago

        $this->clock->at('2026-08-01 10:00:00');
        $this->events->recordFailedBackendLogin('c', null, false, false, '3.3.3.3', null, null); // 28d ago

        $this->clock->at('2026-08-29 12:00:00');

        self::assertSame(1, $this->statistics->failedLogins(DashboardRange::Last24Hours));
        self::assertSame(2, $this->statistics->failedLogins(DashboardRange::Last7Days));
        self::assertSame(3, $this->statistics->failedLogins(DashboardRange::Last30Days));
    }

    public function testFailedLoginSeriesHasOneValuePerBucketAndZeroForEmptyPeriods(): void
    {
        $this->clock->at('2026-08-29 11:15:00');
        $this->events->recordFailedBackendLogin('a', null, false, false, '1.1.1.1', null, null);
        $this->clock->at('2026-08-29 12:00:00');

        $series = $this->statistics->failedLoginSeries(DashboardRange::Last24Hours);

        self::assertCount(12, $series);
        self::assertSame(1, array_sum($series));
        self::assertContains(0, $series);
    }

    public function testTopTargetedUsernamesReResolvesCurrentAccountState(): void
    {
        SqliteDatabase::addUser($this->connection, 'sysadmin', admin: true);

        foreach (['sysadmin' => 3, 'ghost' => 2] as $user => $count) {
            for ($i = 0; $i < $count; ++$i) {
                $this->clock->set('+1 minute');
                $this->events->recordFailedBackendLogin($user, null, false, false, '1.1.1.1', null, null);
            }
        }

        $top = $this->statistics->topTargetedUsernames(DashboardRange::Last30Days, 5);

        self::assertSame('sysadmin', $top[0]->username);
        self::assertSame(UsernameClassification::ValidAdministrator, $top[0]->classification);
        self::assertSame(UsernameClassification::Unknown, $top[1]->classification);
    }

    public function testMonitoringSinceIsTheEarliestRecordedEvent(): void
    {
        self::assertNull($this->statistics->monitoringSince());

        $this->clock->at('2026-08-20 08:00:00');
        $this->events->recordFailedBackendLogin('a', null, false, false, '1.1.1.1', null, null);
        $this->clock->at('2026-08-29 12:00:00');

        self::assertSame('2026-08-20', $this->statistics->monitoringSince()?->format('Y-m-d'));
    }
}
