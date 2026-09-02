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
use Vtinnovations\ContaoSecuritySuite\Check\CheckRegistry;
use Vtinnovations\ContaoSecuritySuite\Enum\RemediationClass;
use Vtinnovations\ContaoSecuritySuite\Enum\RemediationType;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Navigation\SecuritySuiteModule;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingHistoryRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingInput;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\ScanRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\SnapshotRepository;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationCatalog;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationCoordinator;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationHistoryRepository;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationInsight;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationLock;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationRegistry;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationVerifier;
use Vtinnovations\ContaoSecuritySuite\Scan\ScanRunner;
use Vtinnovations\ContaoSecuritySuite\Scan\ScoringService;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FakeRemediationHandler;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FrozenClock;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

/**
 * Section-scoped "Fix all" (#6): a section acts only on the finding categories it owns; the shared
 * coordinator plan and the row hints agree with that.
 */
final class SectionRemediationTest extends TestCase
{
    private Connection $connection;
    private FrozenClock $clock;
    private FindingRepository $findings;

    protected function setUp(): void
    {
        $this->connection = SqliteDatabase::create();
        $this->clock = new FrozenClock(new \DateTimeImmutable('2026-08-29 12:00:00'));
        $this->findings = new FindingRepository($this->connection, $this->clock, new FindingHistoryRepository($this->connection, $this->clock));
    }

    private function coordinator(array $handlers = []): RemediationCoordinator
    {
        $registry = new CheckRegistry([]);
        $events = new SecurityEventRepository($this->connection, $this->clock);

        return new RemediationCoordinator(
            $this->findings,
            new RemediationRegistry($handlers, new RemediationCatalog()),
            new RemediationVerifier($registry),
            new RemediationHistoryRepository($this->connection, $this->clock),
            new RemediationLock(new SnapshotRepository($this->connection, $this->clock), $this->clock),
            new ScanRunner($registry, new ScoringService(), new ScanRepository($this->connection, $this->clock), $this->findings, $events, $this->clock),
            $events,
            $this->connection,
        );
    }

    /**
     * @param array<string, string> $keyToCategory
     */
    private function seed(array $keyToCategory): void
    {
        $this->findings->syncFromScan(array_map(
            static fn (string $cat): FindingInput => new FindingInput('', $cat, Severity::High, '', 'summary', ['e'], null, RemediationType::Automatic, 10),
            [],
        ), 1);

        $inputs = [];
        foreach ($keyToCategory as $key => $cat) {
            $inputs[] = new FindingInput($key, $cat, Severity::High, 'Finding '.$key, 'summary', ['e'], null, RemediationType::Automatic, 10);
        }
        $this->findings->syncFromScan($inputs, 1);
    }

    public function testTheSectionCategoryMapIsConsistent(): void
    {
        self::assertSame(['csp'], SecuritySuiteModule::Csp->findingCategories());
        self::assertSame(['authentication'], SecuritySuiteModule::Login->findingCategories());
        self::assertTrue(SecuritySuiteModule::Headers->ownsFindings());
        self::assertFalse(SecuritySuiteModule::Dashboard->ownsFindings());
        self::assertFalse(SecuritySuiteModule::Issues->ownsFindings());
        self::assertFalse(SecuritySuiteModule::Events->ownsFindings());
    }

    public function testGlobalFixAllCountsEveryFindingWithAWorkingHandlerAndNotZero(): void
    {
        // The exact regression from the screenshots: real handlers exist for several findings,
        // so the global plan must report a non-zero "can be fixed" count (#17).
        $this->seed([
            'files.sensitive_exposure' => 'file_security',
            'csp.configuration' => 'csp',
            'headers.security_headers' => 'http_headers',
            'authentication.backend_2fa' => 'authentication',
            'extensions.abandoned' => 'extensions',
        ]);

        $handlers = [
            new FakeRemediationHandler('h.file', 'files.sensitive_exposure', RemediationClass::AutoConfirm),
            new FakeRemediationHandler('h.csp', 'csp.configuration', RemediationClass::AutoConfirm),
            new FakeRemediationHandler('h.hdr', 'headers.security_headers', RemediationClass::AutoConfirm),
        ];

        $plan = $this->coordinator($handlers)->buildPlan('global');

        self::assertSame(3, $plan->autoFixableCount());
        self::assertNotSame(0, $plan->autoFixableCount());
        // 2FA and the abandoned package still need a person.
        $manualKeys = array_map(static fn ($i): string => $i->finding->checkKey, $plan->manual);
        self::assertContains('authentication.backend_2fa', $manualKeys);
        self::assertContains('extensions.abandoned', $manualKeys);
    }

    public function testASectionPlanContainsOnlyThatSectionsFindings(): void
    {
        $this->seed([
            'csp.configuration' => 'csp',
            'headers.security_headers' => 'http_headers',
            'authentication.backend_2fa' => 'authentication',
        ]);

        $cspHandler = new FakeRemediationHandler('h.csp', 'csp.configuration');
        $plan = $this->coordinator([$cspHandler])->buildSectionPlan(SecuritySuiteModule::Csp);

        self::assertStringStartsWith('section:security_suite_csp', $plan->scope);
        self::assertSame('security_suite_csp', $plan->section);

        $keys = array_map(
            static fn ($item): string => $item->finding->checkKey,
            [...$plan->safe, ...$plan->confirm, ...$plan->manual],
        );
        self::assertSame(['csp.configuration'], $keys, 'only the CSP finding is in the CSP section plan');
    }

    public function testSectionInsightCountsOnlyThatSectionsFindings(): void
    {
        $this->seed([
            'csp.configuration' => 'csp',
            'authentication.backend_2fa' => 'authentication',
            'authentication.request_token' => 'authentication',
        ]);

        $insight = new RemediationInsight($this->findings, new RemediationRegistry([], new RemediationCatalog()));

        self::assertSame(1, $insight->forSection(SecuritySuiteModule::Csp)->open);
        self::assertSame(2, $insight->forSection(SecuritySuiteModule::Login)->open);
        self::assertSame(0, $insight->forSection(SecuritySuiteModule::Files)->open);
    }

    public function testRowRemediationHintsFlagFixableAndGuidedFindings(): void
    {
        $this->seed([
            'csp.configuration' => 'csp',
            'authentication.backend_2fa' => 'authentication',
        ]);

        $cspHandler = new FakeRemediationHandler('h.csp', 'csp.configuration');
        $hints = $this->coordinator([$cspHandler])->rowRemediation($this->findings->openFindings());

        $cspId = (int) $this->connection->fetchOne("SELECT id FROM tl_secsuite_finding WHERE checkKey = 'csp.configuration'");
        $twoFaId = (int) $this->connection->fetchOne("SELECT id FROM tl_secsuite_finding WHERE checkKey = 'authentication.backend_2fa'");

        self::assertTrue($hints[$cspId]['fixable']);
        self::assertFalse($hints[$twoFaId]['fixable']);
        self::assertSame('assisted', $hints[$twoFaId]['class']);
        self::assertSame('/contao?do=user', $hints[$twoFaId]['assistUrl']);
    }

    public function testTwoFactorIsNeverBulkEligible(): void
    {
        $this->seed(['authentication.backend_2fa' => 'authentication']);

        $plan = $this->coordinator()->buildSectionPlan(SecuritySuiteModule::Login);

        self::assertSame([], $plan->allAutoFixableIds(), '2FA is Assisted — never in the auto-fixable set (#19)');
        self::assertCount(1, $plan->manual);
    }
}
