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
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingHistoryRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingInput;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\ScanRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\SnapshotRepository;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationBusyException;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationCatalog;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationCoordinator;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationHistoryRepository;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationLock;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationOutcome;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationRegistry;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationVerifier;
use Vtinnovations\ContaoSecuritySuite\Scan\ScanRunner;
use Vtinnovations\ContaoSecuritySuite\Scan\ScoringService;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FakeRemediationHandler;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FrozenClock;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\MutableCheck;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

final class RemediationCoordinatorTest extends TestCase
{
    private Connection $connection;
    private FrozenClock $clock;
    private FindingRepository $findings;
    private SecurityEventRepository $events;
    private RemediationHistoryRepository $history;

    protected function setUp(): void
    {
        $this->connection = SqliteDatabase::create();
        $this->clock = new FrozenClock(new \DateTimeImmutable('2026-08-29 12:00:00'));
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
        );
    }

    /**
     * Seed every finding in a single scan sync so an earlier finding is not
     * resolved as "missing" by a later seed call.
     */
    private function seedFindings(string ...$checkKeys): void
    {
        $this->findings->syncFromScan(array_map(
            static fn (string $k): FindingInput => new FindingInput($k, 'monitoring', Severity::High, 'Finding '.$k, 'summary', ['e'], null, RemediationType::Automatic, 10),
            $checkKeys,
        ), 1);
    }

    private function seedFinding(string $checkKey): int
    {
        $this->seedFindings($checkKey);

        return $this->idOf($checkKey);
    }

    private function idOf(string $checkKey): int
    {
        return (int) $this->connection->fetchOne('SELECT id FROM tl_secsuite_finding WHERE checkKey = ?', [$checkKey]);
    }

    private function findingStatus(int $id): string
    {
        return (string) $this->connection->fetchOne('SELECT status FROM tl_secsuite_finding WHERE id = ?', [$id]);
    }

    public function testAppliesVerifiesAndResolvesAFinding(): void
    {
        $check = new MutableCheck('test.check');
        $handler = new FakeRemediationHandler('h.test', 'test.check');
        $handler->onApply = static fn () => $check->outcome = CheckOutcome::Passed;

        $id = $this->seedFinding('test.check');
        $outcome = $this->coordinator([$handler], [$check])->remediateFinding($id, 'admin');

        self::assertSame(RemediationOutcome::FIXED, $outcome->status);
        self::assertSame(FindingStatus::Resolved->value, $this->findingStatus($id));
        self::assertSame(1, $handler->applyCalls);

        $rem = $this->connection->fetchAssociative('SELECT * FROM tl_secsuite_remediation WHERE findingId = ?', [$id]);
        self::assertSame('fixed', $rem['result']);
        self::assertSame(1, (int) $rem['verified']);

        $types = $this->connection->fetchFirstColumn('SELECT eventType FROM tl_secsuite_event');
        self::assertContains(EventType::RemediationApplied->value, $types);

        $historyActions = $this->connection->fetchFirstColumn('SELECT action FROM tl_secsuite_finding_history WHERE findingId = ?', [$id]);
        self::assertContains('remediated', $historyActions);
    }

    public function testAFailedApplyLeavesTheFindingOpenAndRecordsTheFailure(): void
    {
        $handler = new FakeRemediationHandler('h.test', 'test.check', throwOnApply: true);
        $id = $this->seedFinding('test.check');

        $outcome = $this->coordinator([$handler], [new MutableCheck('test.check')])->remediateFinding($id, 'admin');

        self::assertSame(RemediationOutcome::FAILED, $outcome->status);
        self::assertSame(FindingStatus::Open->value, $this->findingStatus($id));
        self::assertSame('failed', $this->connection->fetchOne('SELECT result FROM tl_secsuite_remediation WHERE findingId = ?', [$id]));
        self::assertContains(EventType::RemediationFailed->value, $this->connection->fetchFirstColumn('SELECT eventType FROM tl_secsuite_event'));
        self::assertContains('remediation_failed', $this->connection->fetchFirstColumn('SELECT action FROM tl_secsuite_finding_history WHERE findingId = ?', [$id]));
    }

    public function testVerificationFailureKeepsTheFindingOpen(): void
    {
        // The check still reports the condition after apply -> not verified.
        $check = new MutableCheck('test.check');
        $handler = new FakeRemediationHandler('h.test', 'test.check');

        $id = $this->seedFinding('test.check');
        $outcome = $this->coordinator([$handler], [$check])->remediateFinding($id, 'admin');

        self::assertSame(RemediationOutcome::VERIFICATION_FAILED, $outcome->status);
        self::assertSame(FindingStatus::Open->value, $this->findingStatus($id));
        self::assertSame('verification_failed', $this->connection->fetchOne('SELECT result FROM tl_secsuite_remediation WHERE findingId = ?', [$id]));
    }

    public function testRunningFixTwiceIsIdempotent(): void
    {
        $check = new MutableCheck('test.check');
        $handler = new FakeRemediationHandler('h.test', 'test.check');
        $handler->onApply = static fn () => $check->outcome = CheckOutcome::Passed;

        $id = $this->seedFinding('test.check');
        $coordinator = $this->coordinator([$handler], [$check]);

        $coordinator->remediateFinding($id, 'admin');
        $second = $coordinator->remediateFinding($id, 'admin');

        self::assertSame(RemediationOutcome::ALREADY_RESOLVED, $second->status);
        self::assertSame(1, $handler->applyCalls);
    }

    public function testAnIneligibleHandlerIsNotApplied(): void
    {
        $handler = new FakeRemediationHandler('h.test', 'test.check', eligible: false, ineligibleReason: 'needs a person');
        $id = $this->seedFinding('test.check');

        $outcome = $this->coordinator([$handler], [new MutableCheck('test.check')])->remediateFinding($id, 'admin');

        self::assertSame(RemediationOutcome::NOT_ELIGIBLE, $outcome->status);
        self::assertSame(0, $handler->applyCalls);
        self::assertSame(FindingStatus::Open->value, $this->findingStatus($id));
    }

    public function testAFindingWithNoHandlerIsSkippedAsManual(): void
    {
        $id = $this->seedFinding('files.suspicious');
        $outcome = $this->coordinator([], [])->remediateFinding($id, 'admin');

        self::assertSame(RemediationOutcome::SKIPPED_MANUAL, $outcome->status);
        self::assertSame(FindingStatus::Open->value, $this->findingStatus($id));
    }

    public function testRollbackRestoresAndReopens(): void
    {
        $check = new MutableCheck('test.check');
        $handler = new FakeRemediationHandler('h.test', 'test.check');
        $handler->onApply = static fn () => $check->outcome = CheckOutcome::Passed;

        $id = $this->seedFinding('test.check');
        $coordinator = $this->coordinator([$handler], [$check]);
        $coordinator->remediateFinding($id, 'admin');

        // Rolling back restores the insecure configuration, so the check fails again.
        $handler->onApply = null;
        $check->outcome = CheckOutcome::Failed;

        $outcome = $coordinator->rollbackFinding($id, 'admin');

        self::assertSame(RemediationOutcome::ROLLED_BACK, $outcome->status);
        self::assertSame(1, $handler->rollbackCalls);
        self::assertSame(FindingStatus::Open->value, $this->findingStatus($id));
        self::assertSame('rolled_back', $this->connection->fetchOne('SELECT result FROM tl_secsuite_remediation WHERE findingId = ?', [$id]));
        self::assertContains(EventType::RemediationRolledBack->value, $this->connection->fetchFirstColumn('SELECT eventType FROM tl_secsuite_event'));
    }

    public function testBulkFixesTheSafeOnesAndOneFailureDoesNotAbortTheRest(): void
    {
        $checkA = new MutableCheck('a.check');
        $checkB = new MutableCheck('b.check');
        $handlerA = new FakeRemediationHandler('h.a', 'a.check');
        $handlerA->onApply = static fn () => $checkA->outcome = CheckOutcome::Passed;
        $handlerB = new FakeRemediationHandler('h.b', 'b.check', throwOnApply: true);

        $this->seedFindings('a.check', 'b.check');
        $idA = $this->idOf('a.check');
        $idB = $this->idOf('b.check');

        $result = $this->coordinator([$handlerA, $handlerB], [$checkA, $checkB])
            ->remediateBulk([$idA, $idB], 'admin', 'global');

        self::assertSame(1, $result->fixed);
        self::assertSame(1, $result->failed);
        self::assertSame(FindingStatus::Resolved->value, $this->findingStatus($idA));
        self::assertSame(FindingStatus::Open->value, $this->findingStatus($idB));
        self::assertContains(EventType::BulkRemediationCompleted->value, $this->connection->fetchFirstColumn('SELECT eventType FROM tl_secsuite_event'));
    }

    public function testBulkRefusesWhenAnotherBulkRunHoldsTheLock(): void
    {
        $lock = new RemediationLock(new SnapshotRepository($this->connection, $this->clock), $this->clock);
        $lock->acquire('global', 'someone-else');

        $this->expectException(RemediationBusyException::class);
        $this->coordinator([], [])->remediateBulk([1], 'admin', 'global');
    }

    public function testBuildPlanSplitsFindingsByRemediationClass(): void
    {
        $safe = new FakeRemediationHandler('h.safe', 'safe.check', RemediationClass::AutoSafe);
        $confirm = new FakeRemediationHandler('h.confirm', 'confirm.check', RemediationClass::AutoConfirm);
        $blocked = new FakeRemediationHandler('h.blocked', 'blocked.check', RemediationClass::AutoConfirm, eligible: false, ineligibleReason: 'do it by hand');

        $this->seedFindings('safe.check', 'confirm.check', 'blocked.check', 'files.suspicious');

        $plan = $this->coordinator([$safe, $confirm, $blocked], [])->buildPlan('global');

        self::assertCount(1, $plan->safe);
        self::assertCount(1, $plan->confirm);
        self::assertCount(2, $plan->manual);
        self::assertSame(2, $plan->autoFixableCount());
    }
}
