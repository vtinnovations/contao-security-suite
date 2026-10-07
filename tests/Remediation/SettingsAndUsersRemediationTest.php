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

namespace Vtinnovations\ContaoSecuritySuite\Tests\Remediation;

use Doctrine\DBAL\Connection;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;
use Vtinnovations\ContaoSecuritySuite\Check\Checks\SuiteHardeningCheck;
use Vtinnovations\ContaoSecuritySuite\Enum\CheckOutcome;
use Vtinnovations\ContaoSecuritySuite\Enum\FindingStatus;
use Vtinnovations\ContaoSecuritySuite\Enum\RemediationClass;
use Vtinnovations\ContaoSecuritySuite\Enum\RemediationType;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRecord;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Remediation\Guidance\UserGuidance;
use Vtinnovations\ContaoSecuritySuite\Remediation\Handler\SuiteSettingRemediationHandler;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationCatalog;
use Vtinnovations\ContaoSecuritySuite\Security\BackendUserStats;
use Vtinnovations\ContaoSecuritySuite\Settings\SecuritySuiteSettings;
use Vtinnovations\ContaoSecuritySuite\Settings\SettingSchema;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FrozenClock;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SettingsFactory;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;
use Vtinnovations\ContaoSecuritySuite\Users\BackendAccountDirectory;
use Vtinnovations\ContaoSecuritySuite\Users\BackendGroupDirectory;
use Vtinnovations\ContaoSecuritySuite\Users\UserAccessOverview;

/**
 * Suite-owned settings are fully fixable through the central typed service (and Active Protection
 * is never touched); user findings stay human decisions with deep links to the exact record.
 */
final class SettingsAndUsersRemediationTest extends TestCase
{
    private Connection $connection;
    private FrozenClock $clock;
    private SecuritySuiteSettings $settings;

    protected function setUp(): void
    {
        $this->connection = SqliteDatabase::create();
        $this->clock = new FrozenClock(new \DateTimeImmutable('2026-09-01 12:00:00'));
        $this->settings = SettingsFactory::create($this->connection, $this->clock);
    }

    private function finding(string $key): FindingRecord
    {
        return new FindingRecord(1, $key, 'monitoring', Severity::Low, FindingStatus::Open, 't', 's', [], null, RemediationType::Automatic, 5, new \DateTimeImmutable(), new \DateTimeImmutable(), null);
    }

    public function testEveryDeviatingSuiteSettingIsReportedAndRestoredThroughTheCentralService(): void
    {
        $this->settings->update([
            SettingSchema::EVENT_RETENTION_DAYS => '14',
            SettingSchema::MONITORING_ENABLED => '0',
            SettingSchema::FILE_SCAN_ENABLED => '0',
            SettingSchema::ADVISORY_CHECKS_ENABLED => '0',
        ], 'admin');

        $check = new SuiteHardeningCheck($this->settings);
        $result = $check->run();

        self::assertSame(CheckOutcome::Warning, $result->outcome);
        self::assertCount(4, $result->evidence);
        self::assertNotNull($result->summary);

        $handler = new SuiteSettingRemediationHandler($this->settings);
        $finding = $this->finding('suite.hardening');

        self::assertSame(RemediationClass::AutoSafe, $handler->class());
        self::assertTrue($handler->canRun($finding)->eligible);
        self::assertSame(4, \count($handler->preview($finding)->changes));

        $application = $handler->apply($finding, 'admin');

        self::assertSame(30, (int) $this->settings->get(SettingSchema::EVENT_RETENTION_DAYS));
        self::assertTrue((bool) $this->settings->get(SettingSchema::MONITORING_ENABLED));
        self::assertTrue((bool) $this->settings->get(SettingSchema::FILE_SCAN_ENABLED));
        self::assertTrue((bool) $this->settings->get(SettingSchema::ADVISORY_CHECKS_ENABLED));
        self::assertSame(CheckOutcome::Passed, $check->run()->outcome, 'verified by re-running the check');
        self::assertContains('settings_changed', $this->connection->fetchFirstColumn('SELECT eventType FROM tl_secsuite_event'), 'the change is a recorded security event');

        $handler->rollback($finding, $application->snapshot, 'admin');

        self::assertSame(14, (int) $this->settings->get(SettingSchema::EVENT_RETENTION_DAYS));
        self::assertFalse((bool) $this->settings->get(SettingSchema::MONITORING_ENABLED));
        self::assertFalse((bool) $this->settings->get(SettingSchema::FILE_SCAN_ENABLED));
    }

    public function testTheFirstReleaseSnapshotShapeStillRollsBack(): void
    {
        $this->settings->update([SettingSchema::EVENT_RETENTION_DAYS => '30'], 'admin');
        $handler = new SuiteSettingRemediationHandler($this->settings);

        $handler->rollback($this->finding('suite.hardening'), ['event_retention_days' => 14], 'admin');

        self::assertSame(14, (int) $this->settings->get(SettingSchema::EVENT_RETENTION_DAYS));
    }

    public function testActiveProtectionAndTrustedSourcesAreNeverTouched(): void
    {
        $this->settings->update([
            SettingSchema::EVENT_RETENTION_DAYS => '14',
            SettingSchema::PROTECTION_ENABLED => '0',
            SettingSchema::PROTECTION_ATTACK_MODE => '0',
            SettingSchema::PROTECTION_TRUSTED_SOURCES => ['203.0.113.7'],
        ], 'admin');

        (new SuiteSettingRemediationHandler($this->settings))->apply($this->finding('suite.hardening'), 'admin');

        self::assertFalse((bool) $this->settings->get(SettingSchema::PROTECTION_ENABLED), 'enabling protection is an operating decision, not a repair');
        self::assertFalse((bool) $this->settings->get(SettingSchema::PROTECTION_ATTACK_MODE));
        self::assertSame(['203.0.113.7'], $this->settings->get(SettingSchema::PROTECTION_TRUSTED_SOURCES));
    }

    public function testNothingIsOfferedWhenTheBaselineAlreadyHolds(): void
    {
        $handler = new SuiteSettingRemediationHandler($this->settings);

        self::assertFalse($handler->canRun($this->finding('suite.hardening'))->eligible);
        self::assertSame(CheckOutcome::Passed, (new SuiteHardeningCheck($this->settings))->run()->outcome);
    }

    // ---- users ------------------------------------------------------------------------------

    private function userGuidance(): UserGuidance
    {
        $directory = new BackendAccountDirectory($this->connection, $this->clock);
        $overview = new UserAccessOverview(
            $directory,
            new BackendGroupDirectory($this->connection),
            new BackendUserStats($this->connection, $this->clock, false),
            new SecurityEventRepository($this->connection, $this->clock),
            $this->clock,
        );

        $router = $this->createMock(UrlGeneratorInterface::class);
        $router->method('generate')->willReturnCallback(static function (string $route, array $parameters): string {
            return '/contao?'.http_build_query($parameters);
        });

        return new UserGuidance($directory, $overview, $router);
    }

    public function testTwoFactorStaysHumanRequiredButDeepLinksToEveryAffectedAdministrator(): void
    {
        $rootId = SqliteDatabase::addUser($this->connection, 'root', admin: true, twoFactor: false, lastLogin: (new \DateTimeImmutable('-1 day'))->getTimestamp());
        SqliteDatabase::addUser($this->connection, 'safe', admin: true, twoFactor: true, lastLogin: (new \DateTimeImmutable('-1 day'))->getTimestamp());

        self::assertSame(RemediationClass::Assisted, (new RemediationCatalog())->classFor('authentication.backend_2fa'));

        $guidance = $this->userGuidance()->guide($this->finding('authentication.backend_2fa'));
        $urls = array_map(static fn (array $l): string => $l['url'], $guidance->links);

        self::assertContains('/contao?do=user&act=edit&id='.$rootId, $urls);
        self::assertCount(1, $urls, 'only the account that lacks 2FA is linked');
        self::assertSame('configureTwoFactor', $guidance->assistLabelKey);
        self::assertStringContainsString('root', implode(' ', $guidance->instructions));
        self::assertStringContainsString('never', strtolower((string) $guidance->reason));
    }

    public function testPermissionDecisionsAreNeverAutomatedAndLinkToTheExactUser(): void
    {
        $ghost = SqliteDatabase::addUser($this->connection, 'ghost', admin: true, twoFactor: true, lastLogin: (new \DateTimeImmutable('-400 days'))->getTimestamp());

        self::assertSame(RemediationClass::Assisted, (new RemediationCatalog())->classFor('users.admin_hygiene'));
        self::assertSame(RemediationClass::Assisted, (new RemediationCatalog())->classFor('users.privileged_groups'));

        $guidance = $this->userGuidance()->guide($this->finding('users.admin_hygiene'));

        self::assertSame('reviewPermissions', $guidance->assistLabelKey);
        self::assertContains('/contao?do=user&act=edit&id='.$ghost, array_map(static fn (array $l): string => $l['url'], $guidance->links));
        self::assertStringContainsString('never removes', (string) $guidance->reason);
    }

    public function testPrivilegedGroupGuidanceLinksToTheExactContaoGroup(): void
    {
        $groupId = SqliteDatabase::addUserGroup($this->connection, 'Account managers', ['modules' => ['user', 'group']]);
        SqliteDatabase::addUser($this->connection, 'editor', groups: [$groupId]);

        $guidance = $this->userGuidance()->guide($this->finding('users.privileged_groups'));

        self::assertContains('/contao?do=group&act=edit&id='.$groupId, array_map(static fn (array $l): string => $l['url'], $guidance->links));
    }
}
