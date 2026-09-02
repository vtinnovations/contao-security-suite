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

namespace Vtinnovations\ContaoSecuritySuite\Tests\Check;

use Doctrine\DBAL\Connection;
use PHPUnit\Framework\TestCase;
use Vtinnovations\ContaoSecuritySuite\Check\CheckCategory;
use Vtinnovations\ContaoSecuritySuite\Check\CheckRegistry;
use Vtinnovations\ContaoSecuritySuite\Check\Checks\AppEnvironmentCheck;
use Vtinnovations\ContaoSecuritySuite\Check\Checks\BackendTwoFactorCheck;
use Vtinnovations\ContaoSecuritySuite\Check\Checks\CspConfigurationCheck;
use Vtinnovations\ContaoSecuritySuite\Enum\CheckOutcome;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Security\BackendUserStats;
use Vtinnovations\ContaoSecuritySuite\Csp\SiteRootProvider;
use Vtinnovations\ContaoSecuritySuite\Site\RootPageInspector;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FakeCheck;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FrozenClock;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

final class ChecksTest extends TestCase
{
    public function testRegistryDeduplicatesAndReportsCoveredCategories(): void
    {
        $registry = new CheckRegistry([
            new FakeCheck('a', CheckCategory::AUTHENTICATION, CheckOutcome::Passed),
            new FakeCheck('a', CheckCategory::AUTHENTICATION, CheckOutcome::Passed),
            new FakeCheck('b', CheckCategory::CSP, CheckOutcome::Failed),
        ]);

        self::assertSame(2, $registry->count());
        self::assertEqualsCanonicalizing([CheckCategory::AUTHENTICATION, CheckCategory::CSP], $registry->coveredCategories());
    }

    public function testAppEnvironmentCheckFlagsDebugInProduction(): void
    {
        $result = (new AppEnvironmentCheck('prod', true))->run();

        self::assertSame(CheckOutcome::Failed, $result->outcome);
        self::assertSame(Severity::High, $result->severity);
    }

    public function testAppEnvironmentCheckPassesForProductionWithDebugOff(): void
    {
        self::assertSame(CheckOutcome::Passed, (new AppEnvironmentCheck('prod', false))->run()->outcome);
    }

    public function testAppEnvironmentCheckTreatsNonProductionAsInformational(): void
    {
        self::assertSame(CheckOutcome::Info, (new AppEnvironmentCheck('dev', true))->run()->outcome);
    }

    public function testTwoFactorCheckFailsWhenAnAdministratorHasNo2fa(): void
    {
        $connection = SqliteDatabase::create();
        SqliteDatabase::addUser($connection, 'admin1', admin: true, twoFactor: false);
        SqliteDatabase::addUser($connection, 'admin2', admin: true, twoFactor: true);
        SqliteDatabase::addUser($connection, 'editor', admin: false, twoFactor: true);

        $result = $this->twoFactorCheck($connection, enforce: false)->run();

        self::assertSame(CheckOutcome::Failed, $result->outcome);
        self::assertSame(Severity::High, $result->severity);
        self::assertStringContainsString('1 of 2 administrators', $result->title);
    }

    public function testTwoFactorCheckPassesWhenEnforcementIsOn(): void
    {
        $connection = SqliteDatabase::create();
        SqliteDatabase::addUser($connection, 'admin1', admin: true, twoFactor: false);

        self::assertSame(CheckOutcome::Passed, $this->twoFactorCheck($connection, enforce: true)->run()->outcome);
    }

    public function testTwoFactorCheckIgnoresDisabledUsers(): void
    {
        $connection = SqliteDatabase::create();
        SqliteDatabase::addUser($connection, 'admin1', admin: true, twoFactor: true);
        SqliteDatabase::addUser($connection, 'oldadmin', admin: true, twoFactor: false, disabled: true);

        self::assertSame(CheckOutcome::Passed, $this->twoFactorCheck($connection, enforce: false)->run()->outcome);
    }

    public function testCspCheckReportsPerRootModesHonestly(): void
    {
        $connection = SqliteDatabase::create();
        SqliteDatabase::addRoot($connection, 'a.example', csp: true, reportOnly: false);
        SqliteDatabase::addRoot($connection, 'b.example', csp: true, reportOnly: true);
        SqliteDatabase::addRoot($connection, 'c.example', csp: false);

        $result = (new CspConfigurationCheck(new SiteRootProvider($connection)))->run();

        self::assertSame(CheckOutcome::Warning, $result->outcome);
        self::assertStringContainsString('not enforced on 2 of 3', $result->title);
    }

    public function testCspCheckIsInformationalWithNoRoots(): void
    {
        $result = (new CspConfigurationCheck(new SiteRootProvider(SqliteDatabase::create())))->run();

        self::assertSame(CheckOutcome::Info, $result->outcome);
    }

    private function twoFactorCheck(Connection $connection, bool $enforce): BackendTwoFactorCheck
    {
        return new BackendTwoFactorCheck(new BackendUserStats($connection, new FrozenClock(), $enforce));
    }
}
