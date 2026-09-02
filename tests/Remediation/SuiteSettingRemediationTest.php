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
use Vtinnovations\ContaoSecuritySuite\Check\Checks\SuiteHardeningCheck;
use Vtinnovations\ContaoSecuritySuite\Enum\CheckOutcome;
use Vtinnovations\ContaoSecuritySuite\Enum\FindingStatus;
use Vtinnovations\ContaoSecuritySuite\Enum\RemediationType;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingHistoryRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingInput;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRecord;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\ScanRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\SnapshotRepository;
use Vtinnovations\ContaoSecuritySuite\Remediation\Handler\SuiteSettingRemediationHandler;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationCatalog;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationCoordinator;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationHistoryRepository;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationLock;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationOutcome;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationRegistry;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationVerifier;
use Vtinnovations\ContaoSecuritySuite\Check\CheckRegistry;
use Vtinnovations\ContaoSecuritySuite\Scan\ScanRunner;
use Vtinnovations\ContaoSecuritySuite\Scan\ScoringService;
use Vtinnovations\ContaoSecuritySuite\Settings\SecuritySuiteSettings;
use Vtinnovations\ContaoSecuritySuite\Settings\SettingSchema;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FrozenClock;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SettingsFactory;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

/**
 * The one AUTO_SAFE handler, exercised end to end against real services: the
 * check produces a finding, the coordinator applies the fix, the check no longer
 * fires, the finding resolves, and a rollback restores the previous value.
 */
final class SuiteSettingRemediationTest extends TestCase
{
    private Connection $connection;
    private FrozenClock $clock;
    private SecuritySuiteSettings $settings;
    private FindingRepository $findings;

    protected function setUp(): void
    {
        $this->connection = SqliteDatabase::create();
        $this->clock = new FrozenClock(new \DateTimeImmutable('2026-08-29 12:00:00'));
        $this->settings = SettingsFactory::create($this->connection, $this->clock);
        $this->findings = new FindingRepository($this->connection, $this->clock, new FindingHistoryRepository($this->connection, $this->clock));
    }

    private function check(): SuiteHardeningCheck
    {
        return new SuiteHardeningCheck($this->settings);
    }

    public function testTheCheckPassesOnADefaultInstallAndFlagsAShortWindow(): void
    {
        self::assertSame(CheckOutcome::Passed, $this->check()->run()->outcome);

        $this->settings->update([SettingSchema::EVENT_RETENTION_DAYS => '14'], 'admin');
        $result = $this->check()->run();

        self::assertSame(CheckOutcome::Warning, $result->outcome);
        self::assertTrue($result->producesFinding());
    }

    public function testCoordinatorAppliesTheFixVerifiesAndResolvesTheFinding(): void
    {
        $this->settings->update([SettingSchema::EVENT_RETENTION_DAYS => '14'], 'admin');

        $check = $this->check();
        $this->findings->syncFromScan([$this->toInput($check->run())], 1);
        $id = (int) $this->connection->fetchOne('SELECT id FROM tl_secsuite_finding WHERE checkKey = ?', ['suite.hardening']);

        $outcome = $this->coordinator($check)->remediateFinding($id, 'admin');

        self::assertSame(RemediationOutcome::FIXED, $outcome->status);
        self::assertSame(30, (int) $this->settings->get(SettingSchema::EVENT_RETENTION_DAYS));
        self::assertSame(FindingStatus::Resolved->value, $this->connection->fetchOne('SELECT status FROM tl_secsuite_finding WHERE id = ?', [$id]));

        // Idempotent: applying again is a no-op that reports "already resolved".
        self::assertSame(RemediationOutcome::ALREADY_RESOLVED, $this->coordinator($check)->remediateFinding($id, 'admin')->status);
    }

    public function testRollbackRestoresThePreviousRetentionValue(): void
    {
        $this->settings->update([SettingSchema::EVENT_RETENTION_DAYS => '14'], 'admin');

        $check = $this->check();
        $this->findings->syncFromScan([$this->toInput($check->run())], 1);
        $id = (int) $this->connection->fetchOne('SELECT id FROM tl_secsuite_finding WHERE checkKey = ?', ['suite.hardening']);

        $coordinator = $this->coordinator($check);
        $coordinator->remediateFinding($id, 'admin');
        $coordinator->rollbackFinding($id, 'admin');

        self::assertSame(14, (int) $this->settings->get(SettingSchema::EVENT_RETENTION_DAYS));
        self::assertSame(FindingStatus::Open->value, $this->connection->fetchOne('SELECT status FROM tl_secsuite_finding WHERE id = ?', [$id]));
    }

    private function toInput(\Vtinnovations\ContaoSecuritySuite\Check\CheckResult $r): FindingInput
    {
        return new FindingInput($r->key, $r->category, $r->severity, $r->title, $r->summary, $r->evidence, $r->affectedComponent, RemediationType::Automatic, $r->weight);
    }

    private function coordinator(SuiteHardeningCheck $check): RemediationCoordinator
    {
        $registry = new CheckRegistry([$check]);
        $events = new SecurityEventRepository($this->connection, $this->clock);

        return new RemediationCoordinator(
            $this->findings,
            new RemediationRegistry([new SuiteSettingRemediationHandler($this->settings)], new RemediationCatalog()),
            new RemediationVerifier($registry),
            new RemediationHistoryRepository($this->connection, $this->clock),
            new RemediationLock(new SnapshotRepository($this->connection, $this->clock), $this->clock),
            new ScanRunner($registry, new ScoringService(), new ScanRepository($this->connection, $this->clock), $this->findings, $events, $this->clock),
            $events,
            $this->connection,
        );
    }
}
