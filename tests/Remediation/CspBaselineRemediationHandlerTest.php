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
use Vtinnovations\ContaoSecuritySuite\Csp\CspApplicator;
use Vtinnovations\ContaoSecuritySuite\Csp\CspPolicyBuilder;
use Vtinnovations\ContaoSecuritySuite\Csp\CspPolicyValidator;
use Vtinnovations\ContaoSecuritySuite\Csp\CspPresetRegistry;
use Vtinnovations\ContaoSecuritySuite\Csp\CspRuleParser;
use Vtinnovations\ContaoSecuritySuite\Csp\SiteRootProvider;
use Vtinnovations\ContaoSecuritySuite\Enum\FindingStatus;
use Vtinnovations\ContaoSecuritySuite\Enum\RemediationClass;
use Vtinnovations\ContaoSecuritySuite\Enum\RemediationType;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Persistence\CspBackupRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\CspConfigRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRecord;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Remediation\Handler\CspBaselineRemediationHandler;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FrozenClock;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

/**
 * The "No Content Security Policy is configured" one-click fix (#13): it enables an enforcing CSP
 * per website root through the Security Suite's own CSP architecture — never a hard-coded header —
 * captures a `tl_page` backup and can roll back.
 */
final class CspBaselineRemediationHandlerTest extends TestCase
{
    private Connection $connection;
    private FrozenClock $clock;

    protected function setUp(): void
    {
        $this->connection = SqliteDatabase::create();
        $this->clock = new FrozenClock(new \DateTimeImmutable('2026-08-29 12:00:00'));
    }

    private function handler(): CspBaselineRemediationHandler
    {
        $roots = new SiteRootProvider($this->connection);
        $configs = new CspConfigRepository($this->connection, $this->clock);
        $builder = new CspPolicyBuilder(new CspPresetRegistry(), new CspRuleParser(), new CspPolicyValidator());

        return new CspBaselineRemediationHandler(
            $roots,
            $configs,
            new CspApplicator($this->connection, $roots, $builder, $configs, new CspBackupRepository($this->connection, $this->clock), new SecurityEventRepository($this->connection, $this->clock), $this->clock),
            $builder,
        );
    }

    private function finding(): FindingRecord
    {
        return new FindingRecord(
            1, 'csp.configuration', 'csp', Severity::Low, FindingStatus::Open, 'No CSP', 's', [], null,
            RemediationType::Guided, 15, new \DateTimeImmutable(), new \DateTimeImmutable(), null,
        );
    }

    public function testItIsAutoConfirmAndSupportsTheCspConfigurationCheck(): void
    {
        $handler = $this->handler();

        self::assertSame(RemediationClass::AutoConfirm, $handler->class());
        self::assertTrue($handler->supports($this->finding()));
        self::assertSame('csp.apply_baseline', $handler->key());
    }

    public function testItEnablesAnEnforcingCspForARootWithNoPolicy(): void
    {
        SqliteDatabase::addRoot($this->connection, 'example.com', csp: false);
        $handler = $this->handler();

        self::assertTrue($handler->canRun($this->finding())->eligible);

        $application = $handler->apply($this->finding(), 'admin');
        self::assertNotEmpty($application->changes);
        self::assertTrue($application->rollbackAvailable);

        $row = $this->connection->fetchAssociative('SELECT enableCsp, csp, cspReportOnly, cspReportLog FROM tl_page WHERE id = 1');
        self::assertSame(1, (int) $row['enableCsp'], 'CSP is enabled');
        self::assertSame(0, (int) $row['cspReportOnly'], 'enforced, not report-only');
        self::assertSame(0, (int) $row['cspReportLog'], 'violation logging off');
        self::assertNotSame('', trim((string) $row['csp']));

        // Idempotent: the root now enforces, so there is nothing left to do.
        self::assertFalse($handler->canRun($this->finding())->eligible);
    }

    public function testItRefusesWhenARootCarriesAnExistingNonSuitePolicy(): void
    {
        SqliteDatabase::addRoot($this->connection, 'example.com', csp: true, reportOnly: true, cspPolicy: "default-src 'self'; script-src https://cdn.example.com");

        // No tl_secsuite_csp_config row → the Suite did not write this policy.
        self::assertFalse($this->handler()->canRun($this->finding())->eligible);
    }

    public function testRollbackRestoresThePreviousNativeState(): void
    {
        SqliteDatabase::addRoot($this->connection, 'example.com', csp: false);
        $handler = $this->handler();

        $application = $handler->apply($this->finding(), 'admin');
        self::assertSame(1, (int) $this->connection->fetchOne('SELECT enableCsp FROM tl_page WHERE id = 1'));

        $handler->rollback($this->finding(), $application->snapshot, 'admin');

        self::assertSame(0, (int) $this->connection->fetchOne('SELECT enableCsp FROM tl_page WHERE id = 1'), 'CSP is off again');
    }

    public function testItIsNotEligibleWithoutAnyWebsiteRoot(): void
    {
        self::assertFalse($this->handler()->canRun($this->finding())->eligible);
    }
}
