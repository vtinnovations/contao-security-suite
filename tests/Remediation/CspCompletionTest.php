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
use Vtinnovations\ContaoSecuritySuite\Check\Checks\CspInlineStyleCheck;
use Vtinnovations\ContaoSecuritySuite\Check\Checks\CspPolicyQualityCheck;
use Vtinnovations\ContaoSecuritySuite\Csp\CspApplicator;
use Vtinnovations\ContaoSecuritySuite\Csp\CspCapabilities;
use Vtinnovations\ContaoSecuritySuite\Csp\CspPolicyBuilder;
use Vtinnovations\ContaoSecuritySuite\Csp\CspPolicyValidator;
use Vtinnovations\ContaoSecuritySuite\Csp\CspPresetRegistry;
use Vtinnovations\ContaoSecuritySuite\Csp\CspRuleParser;
use Vtinnovations\ContaoSecuritySuite\Csp\CspStateSnapshot;
use Vtinnovations\ContaoSecuritySuite\Csp\SiteRootProvider;
use Vtinnovations\ContaoSecuritySuite\Enum\CheckOutcome;
use Vtinnovations\ContaoSecuritySuite\Enum\FindingStatus;
use Vtinnovations\ContaoSecuritySuite\Enum\RemediationType;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Persistence\CspBackupRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\CspConfigRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRecord;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Remediation\Handler\CspInlineStyleRemediationHandler;
use Vtinnovations\ContaoSecuritySuite\Remediation\Handler\CspReportingRemediationHandler;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FrozenClock;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

/**
 * CSP completion: a managed root whose stored policy drifted from its own configuration is
 * re-applied (with the dropped sources listed and an exact rollback); a foreign or deliberately
 * weak policy is never rewritten; inline styles are scoped without touching script-src.
 */
final class CspCompletionTest extends TestCase
{
    private Connection $connection;
    private FrozenClock $clock;
    private SiteRootProvider $roots;
    private CspConfigRepository $configs;
    private CspApplicator $applicator;
    private CspPolicyValidator $validator;
    private CspPolicyBuilder $builder;
    private CspCapabilities $capabilities;

    protected function setUp(): void
    {
        $this->connection = SqliteDatabase::create();
        $this->clock = new FrozenClock(new \DateTimeImmutable('2026-09-01 12:00:00'));
        $this->buildServices(new CspCapabilities(static fn (): bool => false));
    }

    private function buildServices(CspCapabilities $capabilities): void
    {
        $this->capabilities = $capabilities;
        $this->roots = new SiteRootProvider($this->connection);
        $this->configs = new CspConfigRepository($this->connection, $this->clock);
        $this->validator = new CspPolicyValidator(null, $capabilities);
        $this->builder = new CspPolicyBuilder(new CspPresetRegistry($capabilities), new CspRuleParser($capabilities), $this->validator);
        $this->applicator = new CspApplicator(
            $this->connection,
            $this->roots,
            $this->builder,
            $this->configs,
            new CspBackupRepository($this->connection, $this->clock),
            new SecurityEventRepository($this->connection, $this->clock),
            $this->clock,
        );
    }

    private function finding(string $key): FindingRecord
    {
        return new FindingRecord(1, $key, 'csp', Severity::Medium, FindingStatus::Open, 't', 's', [], null, RemediationType::Guided, 12, new \DateTimeImmutable(), new \DateTimeImmutable(), null);
    }

    private function manage(int $pageId, bool $inlineStyle = false, ?string $customRules = null): void
    {
        $this->connection->insert('tl_secsuite_csp_config', [
            'pageId' => $pageId,
            'managed' => 1,
            'includeBaseline' => 1,
            'allowUnsafeInlineScript' => 0,
            'allowUnsafeInlineStyle' => $inlineStyle ? 1 : 0,
            'presets' => json_encode([]),
            'customRules' => $customRules,
            'compiledPolicy' => "default-src 'self'",
            'updatedBy' => 'admin',
            'appliedAt' => $this->clock->now()->getTimestamp(),
        ]);
    }

    private function qualityHandler(): CspReportingRemediationHandler
    {
        return new CspReportingRemediationHandler($this->roots, $this->configs, $this->validator, $this->applicator, $this->builder);
    }

    private function nativePolicy(int $pageId): string
    {
        return (string) $this->connection->fetchOne('SELECT csp FROM tl_page WHERE id = ?', [$pageId]);
    }

    // ---- policy quality ------------------------------------------------------------------

    public function testADriftedManagedRootIsReappliedListsWhatItDropsAndRollsBackExactly(): void
    {
        $drifted = "default-src 'self'; script-src * https://cdn.example.org";
        $pageId = SqliteDatabase::addRoot($this->connection, 'example.com', csp: true, cspPolicy: $drifted);
        $this->manage($pageId);
        $handler = $this->qualityHandler();
        $finding = $this->finding('csp.policy_quality');

        self::assertTrue($handler->canRun($finding)->eligible);

        $preview = $handler->preview($finding);
        self::assertTrue($preview->rollbackAvailable);
        self::assertStringContainsString('script-src: https://cdn.example.org', implode(' ', $preview->changes), 'a hand-added origin that disappears is listed');

        $application = $handler->apply($finding, 'admin');

        self::assertStringNotContainsString('script-src *', $this->nativePolicy($pageId));
        $this->roots->reset();
        self::assertSame(CheckOutcome::Passed, (new CspPolicyQualityCheck($this->roots, $this->validator, $this->configs))->run()->outcome);

        $handler->rollback($finding, $application->snapshot, 'admin');
        self::assertSame($drifted, $this->nativePolicy($pageId), 'rollback restores the exact previous policy');
    }

    public function testAForeignPolicyIsNeverRewritten(): void
    {
        SqliteDatabase::addRoot($this->connection, 'example.com', csp: true, cspPolicy: "default-src 'self'; script-src *");

        $eligibility = $this->qualityHandler()->canRun($this->finding('csp.policy_quality'));

        self::assertFalse($eligibility->eligible);
        self::assertStringContainsString('by hand', (string) $eligibility->reason);
    }

    public function testAWeaknessThatIsInTheConfigurationItselfStaysManual(): void
    {
        $pageId = SqliteDatabase::addRoot($this->connection, 'example.com', csp: true, cspPolicy: "default-src 'self'; script-src *");
        $this->manage($pageId, customRules: "script-src *");

        self::assertFalse($this->qualityHandler()->canRun($this->finding('csp.policy_quality'))->eligible);
    }

    // ---- inline styles --------------------------------------------------------------------

    private function inlineHandler(): CspInlineStyleRemediationHandler
    {
        return new CspInlineStyleRemediationHandler($this->roots, $this->configs, $this->applicator, $this->capabilities);
    }

    public function testTheLegacyBlanketStyleOptInIsRefusedWhenTheParserCannotExpressStyleSrcAttr(): void
    {
        $pageId = SqliteDatabase::addRoot($this->connection, 'example.com', csp: true, cspPolicy: "default-src 'self'; style-src 'self' 'unsafe-inline'");
        $this->manage($pageId, inlineStyle: true);

        $eligibility = $this->inlineHandler()->canRun($this->finding('csp.inline_styles'));

        self::assertFalse($eligibility->eligible);
        self::assertStringContainsString('relabelling', (string) $eligibility->reason);
    }

    public function testTheLegacyOptInIsScopedToStyleAttributesWithoutTouchingScriptSrc(): void
    {
        $this->buildServices(CspCapabilities::withLevel3Support());
        $before = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'";
        $pageId = SqliteDatabase::addRoot($this->connection, 'example.com', csp: true, cspPolicy: $before);
        $this->manage($pageId, inlineStyle: true);
        $handler = $this->inlineHandler();
        $finding = $this->finding('csp.inline_styles');

        self::assertTrue($handler->canRun($finding)->eligible);
        $application = $handler->apply($finding, 'admin');

        $policy = $this->nativePolicy($pageId);
        self::assertStringContainsString("style-src-attr 'unsafe-inline'", $policy);
        self::assertDoesNotMatchRegularExpression("/(?:^|;\s*)style-src [^;]*'unsafe-inline'/", $policy, 'the blanket allowance is gone');
        self::assertStringNotContainsString("script-src 'unsafe-inline'", $policy, 'script-src is never weakened');
        self::assertFalse($this->configs->forPage($pageId)->allowUnsafeInlineStyle);

        $this->roots->reset();
        self::assertNotSame(CheckOutcome::Warning, (new CspInlineStyleCheck($this->roots, $this->configs))->run()->outcome);

        $handler->rollback($finding, $application->snapshot, 'admin');
        self::assertSame($before, $this->nativePolicy($pageId));
        self::assertTrue($this->configs->forPage($pageId)->allowUnsafeInlineStyle);
    }

    public function testStateSnapshotListsOnlyTheSourcesThatDisappear(): void
    {
        $removed = CspStateSnapshot::removedSources("default-src 'self'; script-src 'self' https://a.test", "default-src 'self'; script-src 'self'");

        self::assertSame(['script-src: https://a.test'], $removed);
    }
}
