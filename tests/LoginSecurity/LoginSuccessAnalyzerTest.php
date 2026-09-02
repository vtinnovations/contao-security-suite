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
use Vtinnovations\ContaoSecuritySuite\LoginSecurity\LoginSuccessAnalyzer;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FrozenClock;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

final class LoginSuccessAnalyzerTest extends TestCase
{
    private Connection $connection;
    private FrozenClock $clock;
    private SecurityEventRepository $events;
    private LoginSuccessAnalyzer $analyzer;

    protected function setUp(): void
    {
        $this->connection = SqliteDatabase::create();
        $this->clock = new FrozenClock(new \DateTimeImmutable('2026-08-29 12:00:00'));
        $this->events = new SecurityEventRepository($this->connection, $this->clock);
        $this->analyzer = new LoginSuccessAnalyzer($this->events, $this->clock);
    }

    public function testASuccessWithNoRecentFailuresIsNotFlagged(): void
    {
        $this->events->recordSuccessfulBackendLogin('admin', 1, true, '10.0.0.1', 'Mozilla/5.0 (Windows NT 10) Chrome/120', null);

        $recent = $this->analyzer->recentSuccesses();
        self::assertCount(1, $recent);
        self::assertFalse($recent[0]->followedFailures());
        self::assertSame([], $this->analyzer->suspiciousSuccesses($recent));
    }

    public function testASuccessAfterManyRecentFailuresIsFlagged(): void
    {
        for ($i = 0; $i < 43; ++$i) {
            $this->clock->set('+1 minute');
            $this->events->recordFailedBackendLogin('admin', 1, true, true, '203.0.113.9', null, null);
        }
        $this->clock->set('+1 minute');
        $this->events->recordSuccessfulBackendLogin('admin', 1, true, '203.0.113.9', 'curl/8', null);

        $suspicious = $this->analyzer->suspiciousSuccesses($this->analyzer->recentSuccesses(20));

        self::assertCount(1, $suspicious);
        self::assertSame('admin', $suspicious[0]->username);
        self::assertSame(43, $suspicious[0]->precedingFailures);
        self::assertTrue($suspicious[0]->targetIsAdmin);
    }

    public function testFailuresForADifferentUsernameDoNotCount(): void
    {
        for ($i = 0; $i < 30; ++$i) {
            $this->clock->set('+1 minute');
            $this->events->recordFailedBackendLogin('someoneelse', null, false, false, '1.1.1.1', null, null);
        }
        $this->events->recordSuccessfulBackendLogin('admin', 1, true, '10.0.0.1', null, null);

        self::assertSame(0, $this->analyzer->recentSuccesses()[0]->precedingFailures);
        self::assertSame([], $this->analyzer->suspiciousSuccesses($this->analyzer->recentSuccesses(20)));
    }
}
