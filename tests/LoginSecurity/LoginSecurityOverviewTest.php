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
use Vtinnovations\ContaoSecuritySuite\Enum\UsernameClassification;
use Vtinnovations\ContaoSecuritySuite\LoginIntelligence\LoginThreatAnalyzer;
use Vtinnovations\ContaoSecuritySuite\LoginIntelligence\LoginThreatNarrator;
use Vtinnovations\ContaoSecuritySuite\LoginSecurity\LoginSecurityOverview;
use Vtinnovations\ContaoSecuritySuite\LoginSecurity\LoginSuccessAnalyzer;
use Vtinnovations\ContaoSecuritySuite\LoginSecurity\LoginTrendService;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Security\BackendUserDirectory;
use Vtinnovations\ContaoSecuritySuite\Security\BackendUserLookup;
use Vtinnovations\ContaoSecuritySuite\Security\BackendUserStats;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FrozenClock;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

final class LoginSecurityOverviewTest extends TestCase
{
    private Connection $connection;
    private FrozenClock $clock;
    private SecurityEventRepository $events;
    private LoginSecurityOverview $overview;

    protected function setUp(): void
    {
        $this->connection = SqliteDatabase::create();
        $this->clock = new FrozenClock(new \DateTimeImmutable('2026-08-29 12:00:00'));
        $this->events = new SecurityEventRepository($this->connection, $this->clock);
        $lookup = new BackendUserLookup($this->connection);

        $this->overview = new LoginSecurityOverview(
            $this->events,
            new LoginThreatAnalyzer($this->events, $lookup, $this->clock),
            new LoginThreatNarrator(),
            new LoginSuccessAnalyzer($this->events, $this->clock),
            new LoginTrendService($this->events, $this->clock),
            new BackendUserStats($this->connection, $this->clock, false),
            new BackendUserDirectory($this->connection, $this->clock),
            $lookup,
            $this->clock,
        );
    }

    public function testFreshInstallHasZeroActivityAndAnEmptyView(): void
    {
        $view = $this->overview->build();

        self::assertFalse($view->hasActivity());
        self::assertSame(0, $view->failed30d);
        self::assertSame([], $view->clusters);
        self::assertSame([], $view->targetedAccounts);
        self::assertNull($view->monitoringSince);
    }

    public function testRealActivityIsAggregatedAndAccountStateReResolved(): void
    {
        SqliteDatabase::addUser($this->connection, 'realadmin', admin: true, twoFactor: false);
        SqliteDatabase::addUser($this->connection, 'editor', twoFactor: true);
        SqliteDatabase::addUser($this->connection, 'gone', disabled: true);

        for ($i = 0; $i < 20; ++$i) {
            $this->clock->set('+2 minutes');
            $this->events->recordFailedBackendLogin('realadmin', 1, true, true, '203.0.113.'.($i % 2), 'curl/8', null);
        }
        $this->events->recordFailedBackendLogin('ghost', null, false, false, '198.51.100.7', null, null);
        $this->events->recordSuccessfulBackendLogin('realadmin', 1, true, '203.0.113.0', 'Mozilla/5.0 (Windows NT 10) Chrome/120', null);

        $view = $this->overview->build();

        self::assertTrue($view->hasActivity());
        self::assertSame(21, $view->failed30d);
        self::assertSame(3, $view->uniqueAttackingIps);
        self::assertSame(2, $view->usernamesTargeted);

        $admin = $view->targetedAccounts[0];
        self::assertSame('realadmin', $admin->username);
        self::assertSame(UsernameClassification::ValidAdministrator, $admin->classification);
        self::assertSame(1, $view->adminUsernamesTargeted);

        // A source that later logged in successfully is flagged.
        $flagged = array_filter($view->sources, static fn ($s): bool => $s->succeededAfterFailures);
        self::assertNotEmpty($flagged);

        // Account concerns: the admin without 2FA and the disabled account.
        $reasons = array_map(static fn ($c): string => $c->reasonKey, $view->accountConcerns);
        self::assertContains('admin_no_2fa', $reasons);
        self::assertContains('disabled', $reasons);

        self::assertNotEmpty($view->clusters);
        self::assertNotEmpty($view->clusterAssessments[0]);
        self::assertStringContainsString('Possible', $view->clusterAssessments[0]);
    }
}
