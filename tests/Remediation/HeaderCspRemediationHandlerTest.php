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
use Vtinnovations\ContaoSecuritySuite\Headers\HeaderApplicator;
use Vtinnovations\ContaoSecuritySuite\Headers\HeaderConfigRepository;
use Vtinnovations\ContaoSecuritySuite\Headers\HeaderPresetRegistry;
use Vtinnovations\ContaoSecuritySuite\Persistence\CspBackupRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\CspConfigRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRecord;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Remediation\Handler\CspReportingRemediationHandler;
use Vtinnovations\ContaoSecuritySuite\Remediation\Handler\HeaderRemediationHandler;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FrozenClock;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

final class HeaderCspRemediationHandlerTest extends TestCase
{
    private Connection $connection;
    private FrozenClock $clock;

    protected function setUp(): void
    {
        $this->connection = SqliteDatabase::create();
        $this->clock = new FrozenClock(new \DateTimeImmutable('2026-08-29 12:00:00'));
    }

    private function finding(string $checkKey): FindingRecord
    {
        return new FindingRecord(
            1, $checkKey, 'http_headers', Severity::Medium, FindingStatus::Open, 't', 's', [], null,
            RemediationType::Guided, 12, new \DateTimeImmutable(), new \DateTimeImmutable(), null,
        );
    }

    private function headerHandler(): HeaderRemediationHandler
    {
        $roots = new SiteRootProvider($this->connection);
        $configs = new HeaderConfigRepository($this->connection, $this->clock);
        $presets = new HeaderPresetRegistry();

        return new HeaderRemediationHandler(
            $roots, $configs,
            new HeaderApplicator($configs, $roots, $presets, new SecurityEventRepository($this->connection, $this->clock), $this->clock),
            $presets,
        );
    }

    public function testHeaderHandlerIsAutoConfirmAndAppliesTheRecommendedPreset(): void
    {
        SqliteDatabase::addRoot($this->connection, 'example.com');
        $handler = $this->headerHandler();
        $finding = $this->finding('headers.security_headers');

        self::assertSame(RemediationClass::AutoConfirm, $handler->class());
        self::assertTrue($handler->supports($finding));
        self::assertTrue($handler->canRun($finding)->eligible);

        $application = $handler->apply($finding, 'admin');
        self::assertNotEmpty($application->changes);

        $row = $this->connection->fetchAssociative('SELECT * FROM tl_secsuite_header_config WHERE pageId = 1');
        self::assertSame(1, (int) $row['managed']);
        self::assertSame('recommended', $row['preset']);

        // Idempotent: the root is now covered, so a second run has nothing to do.
        self::assertFalse($handler->canRun($finding)->eligible);
    }

    public function testHeaderHandlerIsNotEligibleWithoutAnyWebsiteRoot(): void
    {
        self::assertFalse($this->headerHandler()->canRun($this->finding('headers.security_headers'))->eligible);
    }

    private function cspHandler(): CspReportingRemediationHandler
    {
        $roots = new SiteRootProvider($this->connection);
        $configs = new CspConfigRepository($this->connection, $this->clock);
        $validator = new CspPolicyValidator();
        $builder = new CspPolicyBuilder(new CspPresetRegistry(), new CspRuleParser(), $validator);

        return new CspReportingRemediationHandler(
            $roots, $configs, $validator,
            new CspApplicator($this->connection, $roots, $builder, $configs, new CspBackupRepository($this->connection, $this->clock), new SecurityEventRepository($this->connection, $this->clock), $this->clock),
        );
    }

    public function testCspReportingHandlerIsEligibleOnlyForAManagedReportingRoot(): void
    {
        $pageId = SqliteDatabase::addRoot($this->connection, 'example.com', csp: true, reportOnly: true, cspPolicy: "default-src 'self'");
        $this->connection->insert('tl_secsuite_csp_config', [
            'pageId' => $pageId, 'managed' => 1, 'includeBaseline' => 1,
            'allowUnsafeInlineScript' => 0, 'allowUnsafeInlineStyle' => 0,
            'presets' => json_encode([]), 'compiledPolicy' => "default-src 'self'",
            'updatedBy' => 'admin', 'appliedAt' => $this->clock->now()->getTimestamp(),
        ]);

        $handler = $this->cspHandler();
        self::assertSame(RemediationClass::AutoConfirm, $handler->class());
        self::assertTrue($handler->canRun($this->finding('csp.policy_quality'))->eligible);
    }

    public function testCspReportingHandlerRefusesWhenAWildcardSourceIsAlsoPresent(): void
    {
        $pageId = SqliteDatabase::addRoot($this->connection, 'example.com', csp: true, reportOnly: true, cspPolicy: "default-src 'self'; script-src *");
        $this->connection->insert('tl_secsuite_csp_config', [
            'pageId' => $pageId, 'managed' => 1, 'includeBaseline' => 1,
            'allowUnsafeInlineScript' => 0, 'allowUnsafeInlineStyle' => 0,
            'presets' => json_encode([]), 'compiledPolicy' => "default-src 'self'",
            'updatedBy' => 'admin', 'appliedAt' => $this->clock->now()->getTimestamp(),
        ]);

        $eligibility = $this->cspHandler()->canRun($this->finding('csp.policy_quality'));

        self::assertFalse($eligibility->eligible);
        self::assertStringContainsString('by hand', (string) $eligibility->reason);
    }
}
