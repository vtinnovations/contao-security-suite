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

namespace Vtinnovations\ContaoSecuritySuite\Tests\LoginSecurity;

use Doctrine\DBAL\Connection;
use PHPUnit\Framework\TestCase;
use Vtinnovations\ContaoSecuritySuite\Enum\DashboardRange;
use Vtinnovations\ContaoSecuritySuite\LoginSecurity\LoginTrendService;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FrozenClock;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

final class LoginTrendServiceTest extends TestCase
{
    private Connection $connection;
    private FrozenClock $clock;
    private LoginTrendService $service;
    private SecurityEventRepository $events;

    protected function setUp(): void
    {
        $this->connection = SqliteDatabase::create();
        $this->clock = new FrozenClock(new \DateTimeImmutable('2026-08-29 12:00:00'));
        $this->events = new SecurityEventRepository($this->connection, $this->clock);
        $this->service = new LoginTrendService($this->events, $this->clock);
    }

    public function testEmptyTrendHasZeroBucketsForEveryRange(): void
    {
        foreach (DashboardRange::cases() as $range) {
            $trend = $this->service->trend($range);
            self::assertTrue($trend->isEmpty());
            self::assertSame(0, array_sum($trend->failed));
            self::assertSame(0, array_sum($trend->successful));
            self::assertSame($range->buckets(), \count($trend->failed));
        }
    }

    public function testFailedAndSuccessfulLoginsLandInTheirDayBuckets(): void
    {
        $this->clock->at('2026-08-27 09:00:00');
        $this->events->recordFailedBackendLogin('a', null, false, false, '1.1.1.1', null, null);
        $this->events->recordFailedBackendLogin('a', null, false, false, '1.1.1.1', null, null);

        $this->clock->at('2026-08-29 08:00:00');
        $this->events->recordSuccessfulBackendLogin('a', 1, false, '1.1.1.1', null, null);

        $this->clock->at('2026-08-29 12:00:00');
        $trend = $this->service->trend(DashboardRange::Last7Days);

        self::assertFalse($trend->isEmpty());
        self::assertSame(2, $trend->failedTotal());
        self::assertSame(1, $trend->successfulTotal());
        self::assertSame(1, $trend->successful[array_key_last($trend->successful)], 'today is the last bucket');
    }
}
