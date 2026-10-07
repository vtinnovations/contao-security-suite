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
        self::assertSame(3, $view->inv('active'));
        self::assertSame(1, $view->inv('disabled'));
        self::assertSame(2, $view->inv('admins'));
        self::assertSame(1, $view->inv('adminsWithoutTwoFactor'));
        self::assertSame(2, $view->inv('neverLoggedIn'));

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

    public function testContaoSchemaWithoutNonexistentLockedColumnStillEnumeratesUsers(): void
    {
        $connection = SqliteDatabase::create();
        $columns = array_map(static fn ($column): string => $column->getName(), $connection->createSchemaManager()->listTableColumns('tl_user'));

        self::assertNotContains('locked', $columns, 'The fixture follows Contao 5.7 tl_user and must not mask the regression.');

        SqliteDatabase::addUser($connection, 'administrator', admin: true, twoFactor: true);
        SqliteDatabase::addUser($connection, 'editor', admin: false, twoFactor: false);

        $view = $this->overview($connection)->build(UserListCriteria::fromRequest([]));

        self::assertTrue($view->available);
        self::assertSame(2, $view->inv('total'));
        self::assertSame(['administrator', 'editor'], array_map(static fn ($account): string => $account->username, $view->accounts));
    }

    public function testGroupsAndFiltersRemainUsableWithMultipleAndMissingRelations(): void
    {
        $connection = SqliteDatabase::create();
        $editors = SqliteDatabase::addUserGroup($connection, 'Editors', ['modules' => ['article']]);
        $accountAdmins = SqliteDatabase::addUserGroup($connection, 'Account admins', ['modules' => ['user', 'group']]);

        SqliteDatabase::addUser($connection, 'admin', admin: true, twoFactor: true, groups: [$editors]);
        SqliteDatabase::addUser($connection, 'editor', groups: [$editors, $accountAdmins], name: 'Editorial account');
        SqliteDatabase::addUser($connection, 'orphaned', groups: [99999]);
        SqliteDatabase::addUser($connection, 'disabled', disabled: true, groups: [$editors]);

        $all = $this->overview($connection)->build(UserListCriteria::fromRequest(['sort' => 'username']));
        $group = $this->overview($connection)->build(UserListCriteria::fromRequest(['group' => (string) $editors]));
        $search = $this->overview($connection)->build(UserListCriteria::fromRequest(['q' => 'editorial']));
        $disabled = $this->overview($connection)->build(UserListCriteria::fromRequest(['state' => 'disabled']));

        self::assertSame(4, $all->inv('total'));
        self::assertCount(2, $all->groups);
        self::assertSame(4, $all->groups[0]->memberCount + $all->groups[1]->memberCount);
        self::assertCount(3, $group->accounts);
        self::assertSame('editor', $search->accounts[0]->username);
        self::assertSame(['disabled'], array_map(static fn ($account): string => $account->username, $disabled->accounts));
        self::assertArrayNotHasKey(99999, $all->groupNames);
    }

    public function testLastLoginSortKeepsNeverLoggedInAsUnknownAndStaleAdminIsFlagged(): void
    {
        $connection = SqliteDatabase::create();
        $clock = new FrozenClock(new \DateTimeImmutable('2026-08-30 10:00:00'));
        SqliteDatabase::addUser($connection, 'never', admin: true);
        SqliteDatabase::addUser($connection, 'recent', admin: true, twoFactor: true, lastLogin: $clock->now()->modify('-1 day')->getTimestamp());
        SqliteDatabase::addUser($connection, 'stale', admin: true, twoFactor: true, lastLogin: $clock->now()->modify('-181 days')->getTimestamp());

        $overview = new UserAccessOverview(
            new BackendAccountDirectory($connection, $clock),
            new BackendGroupDirectory($connection),
            new BackendUserStats($connection, $clock, false),
            new SecurityEventRepository($connection, $clock),
            $clock,
        );
        $view = $overview->build(UserListCriteria::fromRequest(['sort' => 'last_login']));

        self::assertSame(['recent', 'stale', 'never'], array_map(static fn ($account): string => $account->username, $view->accounts));
        self::assertSame(1, $view->inv('neverLoggedIn'));
        self::assertSame(1, $view->inv('staleAdmins'));
        self::assertNull($view->accounts[2]->lastLogin);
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
