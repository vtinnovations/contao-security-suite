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

namespace Vtinnovations\ContaoSecuritySuite\Tests\Scan;

use Doctrine\DBAL\Connection;
use PHPUnit\Framework\TestCase;
use Vtinnovations\ContaoSecuritySuite\Check\CheckCategory;
use Vtinnovations\ContaoSecuritySuite\Check\CheckRegistry;
use Vtinnovations\ContaoSecuritySuite\Enum\CheckOutcome;
use Vtinnovations\ContaoSecuritySuite\Enum\EventType;
use Vtinnovations\ContaoSecuritySuite\Enum\ScanTrigger;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\ScanRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Scan\ScanRunner;
use Vtinnovations\ContaoSecuritySuite\Scan\ScoringService;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FakeCheck;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FrozenClock;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

final class ScanRunnerTest extends TestCase
{
    private Connection $connection;
    private FrozenClock $clock;

    protected function setUp(): void
    {
        $this->connection = SqliteDatabase::create();
        $this->clock = new FrozenClock(new \DateTimeImmutable('2026-08-29 12:00:00'));
    }

    /**
     * @param list<\Vtinnovations\ContaoSecuritySuite\Check\SecurityCheck> $checks
     */
    private function runner(array $checks): ScanRunner
    {
        return new ScanRunner(
            new CheckRegistry($checks),
            new ScoringService(),
            new ScanRepository($this->connection, $this->clock),
            new FindingRepository($this->connection, $this->clock),
            new SecurityEventRepository($this->connection, $this->clock),
            $this->clock,
        );
    }

    public function testRunPersistsAScanFindingsAndEvents(): void
    {
        $summary = $this->runner([
            new FakeCheck('a.pass', CheckCategory::AUTHENTICATION, CheckOutcome::Passed, 20),
            new FakeCheck('b.fail', CheckCategory::CSP, CheckOutcome::Failed, 20),
            new FakeCheck('c.info', CheckCategory::CONTAO_CORE, CheckOutcome::Info, 0),
        ])->run(ScanTrigger::Manual);

        $scan = $this->connection->fetchAssociative('SELECT * FROM tl_secsuite_scan WHERE id = ?', [$summary->scanId]);
        self::assertSame('completed', $scan['status']);
        self::assertSame(3, (int) $scan['totalChecks']);
        self::assertSame(1, (int) $scan['passedChecks']);
        self::assertSame(50, (int) $scan['score']);

        self::assertSame(1, (int) $this->connection->fetchOne("SELECT COUNT(*) FROM tl_secsuite_finding WHERE status = 'open'"));
        self::assertSame(['b.fail'], $summary->findingChanges->opened);

        $eventTypes = $this->connection->fetchFirstColumn('SELECT eventType FROM tl_secsuite_event ORDER BY id');
        self::assertContains(EventType::ScanStarted->value, $eventTypes);
        self::assertContains(EventType::ScanCompleted->value, $eventTypes);
        self::assertContains(EventType::FindingOpened->value, $eventTypes);
    }

    public function testAThrowingCheckIsRecordedAsCouldNotRunAndOthersStillComplete(): void
    {
        $summary = $this->runner([
            new FakeCheck('ok', CheckCategory::AUTHENTICATION, CheckOutcome::Passed, 10),
            new FakeCheck('broken', CheckCategory::CSP, CheckOutcome::Failed, 10, throws: true),
        ])->run(ScanTrigger::Cli);

        self::assertSame(['broken'], $summary->erroredCheckKeys);
        self::assertSame(1, $summary->erroredChecks());
        self::assertSame(1, $summary->passedChecks);
        self::assertSame('completed', $this->connection->fetchOne('SELECT status FROM tl_secsuite_scan WHERE id = ?', [$summary->scanId]));
        // The broken check produced no finding.
        self::assertSame(0, (int) $this->connection->fetchOne('SELECT COUNT(*) FROM tl_secsuite_finding'));
    }

    public function testASecondRunResolvesAFindingThatNoLongerFails(): void
    {
        $failing = new FakeCheck('flaky', CheckCategory::CSP, CheckOutcome::Failed, 20);
        $passing = new FakeCheck('flaky', CheckCategory::CSP, CheckOutcome::Passed, 20);

        $this->runner([$failing])->run(ScanTrigger::Manual);
        $this->clock->set('+1 hour');
        $summary = $this->runner([$passing])->run(ScanTrigger::Manual);

        self::assertSame(['flaky'], $summary->findingChanges->resolved);
        self::assertSame(0, (int) $this->connection->fetchOne("SELECT COUNT(*) FROM tl_secsuite_finding WHERE status = 'open'"));
        self::assertContains(EventType::FindingResolved->value, $this->connection->fetchFirstColumn('SELECT eventType FROM tl_secsuite_event'));
    }

    public function testScoreHistoryAccumulatesAcrossRuns(): void
    {
        $this->runner([new FakeCheck('a', CheckCategory::CSP, CheckOutcome::Failed, 20)])->run(ScanTrigger::Manual);
        $this->clock->set('+1 day');
        $this->runner([new FakeCheck('a', CheckCategory::CSP, CheckOutcome::Passed, 20)])->run(ScanTrigger::Manual);

        $history = (new ScanRepository($this->connection, $this->clock))->scoreHistory(10);
        self::assertCount(2, $history);
        self::assertSame(0, $history[0]['score']);
        self::assertSame(100, $history[1]['score']);
    }
}
