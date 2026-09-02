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

namespace Vtinnovations\ContaoSecuritySuite\Tests\Edition;

use Doctrine\DBAL\Connection;
use PHPUnit\Framework\TestCase;
use Vtinnovations\ContaoSecuritySuite\Check\CheckRegistry;
use Vtinnovations\ContaoSecuritySuite\Edition\EntitlementPolicy;
use Vtinnovations\ContaoSecuritySuite\Enum\CheckOutcome;
use Vtinnovations\ContaoSecuritySuite\Enum\FindingStatus;
use Vtinnovations\ContaoSecuritySuite\Enum\RemediationType;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingHistoryRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingInput;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\ScanRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\SnapshotRepository;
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
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SignedRecordFactory;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

/**
 * The server-side remediation gate: Free may never fix, fix-all or roll back.
 *
 * Hiding buttons is not the enforcement point — the coordinator itself refuses every
 * configuration-changing operation when the central entitlement service does not grant Remediation,
 * so a crafted POST that reaches the coordinator still changes nothing.
 */
final class RemediationEntitlementGateTest extends TestCase
{
    private Connection $connection;
    private FrozenClock $clock;
    private FindingRepository $findings;
    private SecurityEventRepository $events;
    private RemediationHistoryRepository $history;
    private SignedRecordFactory $factory;

    protected function setUp(): void
    {
        if (!SignedRecordFactory::isSupported()) {
            self::markTestSkipped('The sodium extension is not available.');
        }

        $this->connection = SqliteDatabase::create();
        SqliteDatabase::addRoot($this->connection, SignedRecordFactory::HOST, fallback: true);
        $this->clock = new FrozenClock(new \DateTimeImmutable('2026-08-29 12:00:00'));
        $this->findings = new FindingRepository($this->connection, $this->clock, new FindingHistoryRepository($this->connection, $this->clock));
        $this->events = new SecurityEventRepository($this->connection, $this->clock);
        $this->history = new RemediationHistoryRepository($this->connection, $this->clock);
        $this->factory = new SignedRecordFactory();
    }

    public function testFreeCannotFixAnIndividualFinding(): void
    {
        $check = new MutableCheck('test.check');
        $handler = new FakeRemediationHandler('h.test', 'test.check');
        $handler->onApply = static fn () => $check->outcome = CheckOutcome::Passed;

        $id = $this->seedFinding('test.check');
        $outcome = $this->coordinator([$handler], [$check], $this->freePolicy())->remediateFinding($id, 'admin');

        self::assertSame(RemediationOutcome::NOT_ELIGIBLE, $outcome->status);
        self::assertSame(0, $handler->applyCalls, 'The handler must never run under Free.');
        self::assertSame(FindingStatus::Open->value, $this->findingStatus($id));
        self::assertSame(0, (int) $this->connection->fetchOne('SELECT COUNT(*) FROM tl_secsuite_remediation'));
    }

    public function testFreeCannotRunFixAll(): void
    {
        $checkA = new MutableCheck('a.check');
        $handlerA = new FakeRemediationHandler('h.a', 'a.check');
        $handlerA->onApply = static fn () => $checkA->outcome = CheckOutcome::Passed;

        $this->seedFindings('a.check', 'b.check');
        $ids = [$this->idOf('a.check'), $this->idOf('b.check')];

        $this->coordinator([$handlerA], [$checkA], $this->freePolicy())->remediateBulk($ids, 'admin', 'global');

        self::assertSame(0, $handlerA->applyCalls);
        self::assertSame(0, (int) $this->connection->fetchOne('SELECT COUNT(*) FROM tl_secsuite_remediation'));
        self::assertSame('open', $this->findingStatus($this->idOf('a.check')));
    }

    public function testFreeCannotRollBack(): void
    {
        $check = new MutableCheck('test.check');
        $handler = new FakeRemediationHandler('h.test', 'test.check');
        $handler->onApply = static fn () => $check->outcome = CheckOutcome::Passed;

        $id = $this->seedFinding('test.check');
        $this->coordinator([$handler], [$check], $this->proPolicy())->remediateFinding($id, 'admin');
        self::assertSame(FindingStatus::Resolved->value, $this->findingStatus($id));

        $check->outcome = CheckOutcome::Failed;
        $outcome = $this->coordinator([$handler], [$check], $this->freePolicy())->rollbackFinding($id, 'admin');

        self::assertSame(RemediationOutcome::NOT_ELIGIBLE, $outcome->status);
        self::assertSame(FindingStatus::Resolved->value, $this->findingStatus($id), 'Rollback must not have run.');
    }

    public function testProCanFix(): void
    {
        $check = new MutableCheck('test.check');
        $handler = new FakeRemediationHandler('h.test', 'test.check');
        $handler->onApply = static fn () => $check->outcome = CheckOutcome::Passed;

        $id = $this->seedFinding('test.check');
        $outcome = $this->coordinator([$handler], [$check], $this->proPolicy())->remediateFinding($id, 'admin');

        self::assertSame(RemediationOutcome::FIXED, $outcome->status);
        self::assertSame(1, $handler->applyCalls);
    }

    public function testANullEntitlementServiceIsBackwardCompatible(): void
    {
        $check = new MutableCheck('test.check');
        $handler = new FakeRemediationHandler('h.test', 'test.check');
        $handler->onApply = static fn () => $check->outcome = CheckOutcome::Passed;

        $id = $this->seedFinding('test.check');
        $outcome = $this->coordinator([$handler], [$check], null)->remediateFinding($id, 'admin');

        self::assertSame(RemediationOutcome::FIXED, $outcome->status);
    }

    private function freePolicy(): EntitlementPolicy
    {
        return new EntitlementPolicy($this->factory->resolver($this->connection, null));
    }

    private function proPolicy(): EntitlementPolicy
    {
        return new EntitlementPolicy($this->factory->resolver($this->connection, $this->factory->recordBytes()));
    }

    /**
     * @param list<\Vtinnovations\ContaoSecuritySuite\Remediation\RemediationHandler> $handlers
     * @param list<\Vtinnovations\ContaoSecuritySuite\Check\SecurityCheck>            $checks
     */
    private function coordinator(array $handlers, array $checks, ?EntitlementPolicy $entitlement): RemediationCoordinator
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
            null,
            $entitlement,
        );
    }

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
}
