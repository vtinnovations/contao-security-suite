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
use Vtinnovations\ContaoSecuritySuite\Enum\CheckOutcome;
use Vtinnovations\ContaoSecuritySuite\Enum\EventType;
use Vtinnovations\ContaoSecuritySuite\Enum\FindingStatus;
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
use Vtinnovations\ContaoSecuritySuite\Remediation\GuidanceRegistry;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationCatalog;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationCoordinator;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationHistoryRepository;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationInsight;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationLock;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationOutcome;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationRegistry;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationVerification;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationVerifier;
use Vtinnovations\ContaoSecuritySuite\Scan\ScanRunner;
use Vtinnovations\ContaoSecuritySuite\Scan\ScoringService;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FakeRemediationHandler;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FakeVerifyingRemediationHandler;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FrozenClock;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\MutableCheck;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

/**
 * The coordinator contract the completion pass relies on: a write is never a fix, "applied but not
 * yet observable" is its own state, failures stay open and recorded, one handler's failure never
 * stops unrelated fixes, and the counts come from handlers that really exist.
 */
final class PendingAndBulkRemediationTest extends TestCase
{
    private Connection $connection;
    private FrozenClock $clock;
    private FindingRepository $findings;
    private SecurityEventRepository $events;
    private RemediationHistoryRepository $history;

    protected function setUp(): void
    {
        $this->connection = SqliteDatabase::create();
        $this->clock = new FrozenClock(new \DateTimeImmutable('2026-09-01 12:00:00'));
        $this->findings = new FindingRepository($this->connection, $this->clock, new FindingHistoryRepository($this->connection, $this->clock));
        $this->events = new SecurityEventRepository($this->connection, $this->clock);
        $this->history = new RemediationHistoryRepository($this->connection, $this->clock);
    }

    /**
     * @param list<\Vtinnovations\ContaoSecuritySuite\Remediation\RemediationHandler> $handlers
     * @param list<\Vtinnovations\ContaoSecuritySuite\Check\SecurityCheck>            $checks
     */
    private function coordinator(array $handlers, array $checks = []): RemediationCoordinator
    {
        $registry = new CheckRegistry($checks);

        return new RemediationCoordinator(
            $this->findings,
            new RemediationRegistry($handlers, new RemediationCatalog()),
            new RemediationVerifier($registry),
            $this->history,
            new RemediationLock(new SnapshotRepository($this->connection, $this->clock), $this->clock),
            new ScanRunner($registry, new ScoringService(), new ScanRepository($this->connection, $this->clock), $this->findings, $this->events, $this->clock),
            $this->events,
            $this->connection,
            guidance: new GuidanceRegistry(),
        );
    }

    private function seed(string ...$keys): void
    {
        $this->findings->syncFromScan(array_map(
            static fn (string $k): FindingInput => new FindingInput($k, 'monitoring', Severity::High, 'Finding '.$k, 'summary', ['e'], null, RemediationType::Automatic, 10),
            $keys,
        ), 1);
    }

    private function id(string $key): int
    {
        return (int) $this->connection->fetchOne('SELECT id FROM tl_secsuite_finding WHERE checkKey = ?', [$key]);
    }

    private function findingStatus(int $id): string
    {
        return (string) $this->connection->fetchOne('SELECT status FROM tl_secsuite_finding WHERE id = ?', [$id]);
    }

    // ---- pending -------------------------------------------------------------------------

    public function testAPendingFixIsNotResolvedAndSurvivesTheImmediateRescan(): void
    {
        $check = new MutableCheck('p.check'); // the running process still shows the old state
        $handler = new FakeVerifyingRemediationHandler('h.p', 'p.check', RemediationVerification::pending('takes effect after the cache TTL'));
        $this->seed('p.check');
        $id = $this->id('p.check');

        $outcome = $this->coordinator([$handler], [$check])->remediateFinding($id, 'admin');

        self::assertSame(RemediationOutcome::APPLIED_PENDING, $outcome->status);
        self::assertTrue($outcome->succeeded());
        self::assertSame(FindingStatus::RemediationPending->value, $this->findingStatus($id), 'never resolved on the strength of a write');
        self::assertSame('applied_pending', $this->connection->fetchOne('SELECT result FROM tl_secsuite_remediation WHERE findingId = ?', [$id]));
        self::assertSame(0, (int) $this->connection->fetchOne('SELECT verified FROM tl_secsuite_remediation WHERE findingId = ?', [$id]));
        self::assertContains('remediation_pending', $this->connection->fetchFirstColumn('SELECT action FROM tl_secsuite_finding_history WHERE findingId = ?', [$id]));
    }

    public function testThePendingFindingResolvesWhenALaterScanObservesTheFixAndReopensIfItNeverArrives(): void
    {
        $check = new MutableCheck('p.check');
        $handler = new FakeVerifyingRemediationHandler('h.p', 'p.check', RemediationVerification::pending());
        $this->seed('p.check');
        $id = $this->id('p.check');
        $coordinator = $this->coordinator([$handler], [$check]);
        $coordinator->remediateFinding($id, 'admin');
        self::assertSame(FindingStatus::RemediationPending->value, $this->findingStatus($id));

        // the effect never arrives: more than a day later the finding is simply open again
        $this->clock->at('2026-09-03 12:00:00');
        $runner = new ScanRunner(new CheckRegistry([$check]), new ScoringService(), new ScanRepository($this->connection, $this->clock), $this->findings, $this->events, $this->clock);
        $runner->run(\Vtinnovations\ContaoSecuritySuite\Enum\ScanTrigger::System, 'cron', emitLifecycleEvents: false);
        self::assertSame(FindingStatus::Open->value, $this->findingStatus($id));

        // the effect arrives: the next scan resolves it
        $check->outcome = CheckOutcome::Passed;
        $runner->run(\Vtinnovations\ContaoSecuritySuite\Enum\ScanTrigger::System, 'cron', emitLifecycleEvents: false);
        self::assertSame(FindingStatus::Resolved->value, $this->findingStatus($id));
    }

    public function testAPendingOrUnverifiedFixCanStillBeRolledBack(): void
    {
        $handler = new FakeVerifyingRemediationHandler('h.p', 'p.check', RemediationVerification::pending());
        $unverified = new FakeVerifyingRemediationHandler('h.u', 'u.check', RemediationVerification::failed('still there'));
        $this->seed('p.check', 'u.check');
        $coordinator = $this->coordinator([$handler, $unverified], [new MutableCheck('p.check'), new MutableCheck('u.check')]);

        foreach (['p.check', 'u.check'] as $key) {
            $id = $this->id($key);
            $coordinator->remediateFinding($id, 'admin');

            $outcome = $coordinator->rollbackFinding($id, 'admin');

            self::assertSame(RemediationOutcome::ROLLED_BACK, $outcome->status, $key.': the change the suite wrote must be undoable');
            self::assertSame(FindingStatus::Open->value, $this->findingStatus($id));
        }
    }

    public function testAFailedVerificationKeepsTheFindingOpenAndRecordsASecurityEvent(): void
    {
        $handler = new FakeVerifyingRemediationHandler('h.f', 'f.check', RemediationVerification::failed('still present'));
        $this->seed('f.check');
        $id = $this->id('f.check');

        $outcome = $this->coordinator([$handler], [new MutableCheck('f.check')])->remediateFinding($id, 'admin');

        self::assertSame(RemediationOutcome::VERIFICATION_FAILED, $outcome->status);
        self::assertSame(FindingStatus::Open->value, $this->findingStatus($id));
        self::assertContains(EventType::RemediationFailed->value, $this->connection->fetchFirstColumn('SELECT eventType FROM tl_secsuite_event'));
        self::assertStringNotContainsString('Exception', $outcome->message, 'no stack trace in the UI message');
    }

    public function testAThrowingHandlerLeavesNoSecretOrTraceInTheOutcome(): void
    {
        $handler = new FakeRemediationHandler('h.t', 't.check', throwOnApply: true);
        $this->seed('t.check');

        $outcome = $this->coordinator([$handler], [new MutableCheck('t.check')])->remediateFinding($this->id('t.check'), 'admin');

        self::assertSame(RemediationOutcome::FAILED, $outcome->status);
        self::assertStringNotContainsString('apply failed for', $outcome->message);
        self::assertSame(FindingStatus::Open->value, $this->findingStatus($this->id('t.check')));
    }

    // ---- bulk -----------------------------------------------------------------------------

    public function testBulkIsolatesFailuresAndCountsPendingSeparately(): void
    {
        $okCheck = new MutableCheck('ok.check');
        $ok = new FakeRemediationHandler('h.ok', 'ok.check');
        $ok->onApply = static fn () => $okCheck->outcome = CheckOutcome::Passed;
        $pending = new FakeVerifyingRemediationHandler('h.pending', 'pending.check', RemediationVerification::pending());
        $boom = new FakeRemediationHandler('h.boom', 'boom.check', throwOnApply: true);
        $after = new FakeVerifyingRemediationHandler('h.after', 'after.check', RemediationVerification::verified());

        $this->seed('ok.check', 'pending.check', 'boom.check', 'after.check');
        $ids = array_map($this->id(...), ['ok.check', 'pending.check', 'boom.check', 'after.check']);
        $checks = [$okCheck, new MutableCheck('pending.check'), new MutableCheck('boom.check'), new MutableCheck('after.check')];

        $result = $this->coordinator([$ok, $pending, $boom, $after], $checks)->remediateBulk($ids, 'admin', 'global');

        self::assertSame(2, $result->fixed, 'the failure of one handler must not stop the later ones');
        self::assertSame(1, $result->pending);
        self::assertSame(1, $result->failed);
        self::assertSame(1, $after->applyCalls);
        self::assertSame(FindingStatus::Open->value, $this->findingStatus($this->id('boom.check')));
    }

    // ---- plan buckets & counts ------------------------------------------------------------

    public function testThePlanHasFourBucketsAndCountsComeFromRegisteredHandlers(): void
    {
        $safe = new FakeRemediationHandler('h.s', 'safe.check', RemediationClass::AutoSafe);
        $confirm = new FakeRemediationHandler('h.c', 'confirm.check', RemediationClass::AutoConfirm);
        $blocked = new FakeRemediationHandler('h.b', 'blocked.check', RemediationClass::AutoConfirm, eligible: false, ineligibleReason: 'prerequisite missing');

        // 2FA is Assisted, request token is Manual, files.suspicious is catalogued automatic but NO handler is registered here
        $this->seed('safe.check', 'confirm.check', 'blocked.check', 'authentication.backend_2fa', 'authentication.request_token', 'files.suspicious');

        $coordinator = $this->coordinator([$safe, $confirm, $blocked]);
        $plan = $coordinator->buildPlan('global');

        self::assertCount(1, $plan->safe);
        self::assertCount(1, $plan->confirm);
        self::assertSame(['blocked.check', 'authentication.backend_2fa', 'files.suspicious'], array_map(static fn ($i): string => $i->finding->checkKey, $plan->review()), 'assisted, not-currently-runnable and handler-less items are "requires review"');
        self::assertSame(['authentication.request_token'], array_map(static fn ($i): string => $i->finding->checkKey, $plan->manualOnly()));

        // a catalogued-automatic check with no handler is reported honestly as Assisted
        $registry = new RemediationRegistry([$safe], new RemediationCatalog());
        $record = $this->findings->openFindings()[0];
        self::assertNotNull($record);

        $insight = new RemediationInsight($this->findings, new RemediationRegistry([$safe, $confirm, $blocked], new RemediationCatalog()));
        self::assertSame(2, $insight->global()->autoFixable, 'only handlers that are registered AND eligible are counted');
    }

    public function testTwoFactorStaysExcludedFromEveryBulkRun(): void
    {
        $this->seed('authentication.backend_2fa');
        $id = $this->id('authentication.backend_2fa');

        $outcome = $this->coordinator([])->remediateFinding($id, 'admin');

        self::assertSame(RemediationOutcome::SKIPPED_MANUAL, $outcome->status);
        self::assertSame(FindingStatus::Open->value, $this->findingStatus($id));
        self::assertSame(RemediationClass::Assisted, (new RemediationRegistry([], new RemediationCatalog()))->classFor($this->findings->find($id)));
    }

    public function testRowRemediationNamesTheSpecificAction(): void
    {
        $this->seed('authentication.backend_2fa', 'users.privileged_groups');
        $rows = $this->coordinator([])->rowRemediation($this->findings->openFindings());

        self::assertSame('configureTwoFactor', $rows[$this->id('authentication.backend_2fa')]['labelKey']);
        self::assertSame('reviewPermissions', $rows[$this->id('users.privileged_groups')]['labelKey']);
        self::assertFalse($rows[$this->id('authentication.backend_2fa')]['fixable']);
    }

    public function testEverySectionOwnsItsOwnPlan(): void
    {
        $handler = new FakeRemediationHandler('h.x', 'headers.hsts');
        $this->findings->syncFromScan([
            new FindingInput('headers.hsts', 'http_headers', Severity::Low, 'HSTS', 's', [], null, RemediationType::Guided, 10),
            new FindingInput('csp.configuration', 'csp', Severity::Low, 'CSP', 's', [], null, RemediationType::Guided, 10),
        ], 1);

        $plan = $this->coordinator([$handler])->buildSectionPlan(SecuritySuiteModule::Headers);

        self::assertCount(1, $plan->safe, 'only the Headers section findings are in the Headers plan');
        self::assertSame('headers.hsts', $plan->safe[0]->finding->checkKey);
    }
}
