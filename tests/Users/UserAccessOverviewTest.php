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

namespace Vtinnovations\ContaoSecuritySuite\Tests\Users;

use PHPUnit\Framework\TestCase;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Security\BackendUserStats;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FrozenClock;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;
use Vtinnovations\ContaoSecuritySuite\Users\BackendAccountDirectory;
use Vtinnovations\ContaoSecuritySuite\Users\BackendGroup;
use Vtinnovations\ContaoSecuritySuite\Users\BackendGroupDirectory;
use Vtinnovations\ContaoSecuritySuite\Users\UserAccessOverview;
use Vtinnovations\ContaoSecuritySuite\Users\UserListCriteria;

final class UserAccessOverviewTest extends TestCase
{
    public function testInventoryAndAdminWithout2faConcern(): void
    {
        $connection = SqliteDatabase::create();
        SqliteDatabase::addUser($connection, 'root', admin: true, twoFactor: false, lastLogin: (new \DateTimeImmutable('-1 day'))->getTimestamp());
        SqliteDatabase::addUser($connection, 'admin2', admin: true, twoFactor: true, lastLogin: (new \DateTimeImmutable('-1 day'))->getTimestamp());
        SqliteDatabase::addUser($connection, 'editor', twoFactor: true);
        SqliteDatabase::addUser($connection, 'olduser', disabled: true);

        $view = $this->overview($connection)->build(UserListCriteria::fromRequest([]));

        self::assertTrue($view->available);
        self::assertSame(4, $view->inv('total'));
        self::assertSame(2, $view->inv('admins'));
        self::assertSame(1, $view->inv('adminsWithoutTwoFactor'));

        $reasons = array_map(static fn ($c): string => $c->reasonKey, $view->concerns);
        self::assertContains('admin_no_2fa', $reasons);
    }

    public function testStaleAndDisabledAdminConcerns(): void
    {
        $connection = SqliteDatabase::create();
        SqliteDatabase::addUser($connection, 'ghost', admin: true, twoFactor: true, lastLogin: (new \DateTimeImmutable('-400 days'))->getTimestamp());
        SqliteDatabase::addUser($connection, 'exadmin', admin: true, twoFactor: true, disabled: true);

        $reasons = array_map(static fn ($c): string => $c->reasonKey, $this->overview($connection)->auditConcerns());

        self::assertContains('dormant_admin', $reasons);
        self::assertContains('disabled_admin', $reasons);
    }

    public function testTargetedAdminUsernameIsCorrelatedFromLoginTelemetry(): void
    {
        $connection = SqliteDatabase::create();
        $clock = new FrozenClock(new \DateTimeImmutable('2026-08-30 10:00:00'));
        SqliteDatabase::addUser($connection, 'admin', admin: true, twoFactor: true);

        $events = new SecurityEventRepository($connection, $clock);
        for ($n = 0; $n < 30; ++$n) {
            $events->recordFailedBackendLogin('admin', 1, true, true, '203.0.113.'.($n % 4), 'curl', 'contao_backend');
            $clock->set('+2 minutes');
        }

        $overview = new UserAccessOverview(
            new BackendAccountDirectory($connection, $clock),
            new BackendGroupDirectory($connection),
            new BackendUserStats($connection, $clock, false),
            $events,
            $clock,
        );

        $reasons = array_map(static fn ($c): string => $c->reasonKey, $overview->auditConcerns());
        self::assertContains('targeted_admin', $reasons);
    }

    public function testGroupReviewFlags(): void
    {
        $group = new BackendGroup(1, 'Editors+', ['article', 'user', 'settings'], ['f4'], ['abc'], [], [], false, 3);

        self::assertTrue($group->canManageAccounts());
        self::assertTrue($group->canManageSettings());
        self::assertTrue($group->isBroadlyPrivileged());
        self::assertNotEmpty($group->reviewFlags());
    }

    public function testFilterByRoleAndTwoFactor(): void
    {
        $connection = SqliteDatabase::create();
        SqliteDatabase::addUser($connection, 'a1', admin: true, twoFactor: false);
        SqliteDatabase::addUser($connection, 'e1', twoFactor: true);
        SqliteDatabase::addUser($connection, 'e2', twoFactor: false);

        $view = $this->overview($connection)->build(UserListCriteria::fromRequest(['role' => 'user', 'twofa' => 'without']));

        self::assertCount(1, $view->accounts);
        self::assertSame('e2', $view->accounts[0]->username);
    }

    private function overview(\Doctrine\DBAL\Connection $connection): UserAccessOverview
    {
        $clock = new FrozenClock(new \DateTimeImmutable('2026-08-30 10:00:00'));

        return new UserAccessOverview(
            new BackendAccountDirectory($connection, $clock),
            new BackendGroupDirectory($connection),
            new BackendUserStats($connection, $clock, false),
            new SecurityEventRepository($connection, $clock),
            $clock,
        );
    }
}
