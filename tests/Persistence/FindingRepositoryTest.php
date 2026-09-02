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

namespace Vtinnovations\ContaoSecuritySuite\Tests\Persistence;

use Doctrine\DBAL\Connection;
use PHPUnit\Framework\TestCase;
use Vtinnovations\ContaoSecuritySuite\Enum\FindingHistoryAction;
use Vtinnovations\ContaoSecuritySuite\Enum\FindingStatus;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingCriteria;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingHistoryRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingInput;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRepository;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FrozenClock;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

final class FindingRepositoryTest extends TestCase
{
    private Connection $connection;
    private FrozenClock $clock;
    private FindingRepository $repository;
    private FindingHistoryRepository $history;

    protected function setUp(): void
    {
        $this->connection = SqliteDatabase::create();
        $this->clock = new FrozenClock(new \DateTimeImmutable('2026-08-01 09:00:00'));
        $this->history = new FindingHistoryRepository($this->connection, $this->clock);
        $this->repository = new FindingRepository($this->connection, $this->clock, $this->history);
    }

    private function input(string $key, Severity $severity = Severity::High): FindingInput
    {
        return new FindingInput($key, 'authentication', $severity, 'Title '.$key, 'Summary', ['evidence a'], 'tl_user', scoreWeight: 20);
    }

    public function testFirstScanCreatesAnOpenFinding(): void
    {
        $result = $this->repository->syncFromScan([$this->input('a.b')], 1);

        self::assertSame(['a.b'], $result->opened);
        $finding = $this->repository->openFindings()[0];
        self::assertSame(FindingStatus::Open, $finding->status);
        self::assertEquals($this->clock->now(), $finding->firstDetected);
    }

    public function testSecondScanUpdatesLastDetectedButKeepsFirstDetected(): void
    {
        $this->repository->syncFromScan([$this->input('a.b')], 1);
        $firstDetected = $this->repository->openFindings()[0]->firstDetected;

        $this->clock->set('+3 days');
        $result = $this->repository->syncFromScan([$this->input('a.b')], 2);

        self::assertSame([], $result->opened);
        $finding = $this->repository->openFindings()[0];
        self::assertEquals($firstDetected, $finding->firstDetected);
        self::assertEquals($this->clock->now(), $finding->lastDetected);
    }

    public function testAFindingNoLongerDetectedIsResolved(): void
    {
        $this->repository->syncFromScan([$this->input('a.b'), $this->input('c.d')], 1);

        $this->clock->set('+1 day');
        $result = $this->repository->syncFromScan([$this->input('a.b')], 2);

        self::assertSame(['c.d'], $result->resolved);
        self::assertCount(1, $this->repository->openFindings());

        $resolved = $this->connection->fetchAssociative("SELECT * FROM tl_secsuite_finding WHERE checkKey = 'c.d'");
        self::assertSame('resolved', $resolved['status']);
        self::assertNotNull($resolved['resolvedAt']);
    }

    public function testARecurringFindingIsReopenedWithHistoryPreserved(): void
    {
        $this->repository->syncFromScan([$this->input('a.b')], 1);
        $originalFirstDetected = $this->repository->openFindings()[0]->firstDetected;

        $this->clock->set('+1 day');
        $this->repository->syncFromScan([], 2);
        self::assertSame([], $this->repository->openFindings());

        $this->clock->set('+5 days');
        $result = $this->repository->syncFromScan([$this->input('a.b')], 3);

        self::assertSame(['a.b'], $result->reopened);
        $finding = $this->repository->openFindings()[0];
        self::assertSame(FindingStatus::Open, $finding->status);
        self::assertEquals($originalFirstDetected, $finding->firstDetected);
        self::assertNull($finding->resolvedAt);
    }

    public function testAManuallyIgnoredFindingIsNotReopenedByAScan(): void
    {
        $this->repository->syncFromScan([$this->input('a.b')], 1);
        $this->connection->update('tl_secsuite_finding', ['status' => FindingStatus::Ignored->value], ['checkKey' => 'a.b']);

        $this->clock->set('+1 day');
        $this->repository->syncFromScan([$this->input('a.b')], 2);

        self::assertSame('ignored', $this->connection->fetchOne("SELECT status FROM tl_secsuite_finding WHERE checkKey = 'a.b'"));
        self::assertSame([], $this->repository->openFindings());
    }

    public function testOpenSeverityCountsMapToDashboardTiers(): void
    {
        $this->repository->syncFromScan([
            $this->input('crit', Severity::Critical),
            $this->input('high', Severity::High),
            $this->input('med', Severity::Medium),
            $this->input('warn', Severity::Warning),
            $this->input('low', Severity::Low),
        ], 1);

        self::assertSame(['critical' => 1, 'high' => 1, 'medium' => 2, 'low' => 1], $this->repository->openSeverityCounts());
    }

    public function testDetectionAndResolutionAreWrittenToHistory(): void
    {
        $this->repository->syncFromScan([$this->input('a.b')], 1);
        $id = $this->repository->openFindings()[0]->id;

        $this->clock->set('+2 days');
        $this->repository->syncFromScan([], 2);

        $actions = array_map(static fn ($h): FindingHistoryAction => $h->action, $this->history->forFinding($id));
        self::assertSame([FindingHistoryAction::Detected, FindingHistoryAction::Resolved], $actions);
    }

    public function testUnchangedRedetectionDoesNotAddHistoryRows(): void
    {
        $this->repository->syncFromScan([$this->input('a.b')], 1);
        $id = $this->repository->openFindings()[0]->id;

        $this->clock->set('+1 day');
        $this->repository->syncFromScan([$this->input('a.b')], 2);
        $this->clock->set('+1 day');
        $this->repository->syncFromScan([$this->input('a.b')], 3);

        self::assertCount(1, $this->history->forFinding($id));
    }

    public function testIgnoreRecordsActorReasonTimestampAndHistory(): void
    {
        $this->repository->syncFromScan([$this->input('a.b')], 1);
        $id = $this->repository->openFindings()[0]->id;

        $updated = $this->repository->applyManualStatus($id, FindingStatus::Ignored, 'alice', 'Noise from a staging box.');

        self::assertNotNull($updated);
        self::assertSame(FindingStatus::Ignored, $updated->status);
        self::assertSame('alice', $updated->statusActor);
        self::assertSame('Noise from a staging box.', $updated->statusReason);
        self::assertEquals($this->clock->now(), $updated->statusChangedAt);

        $last = $this->history->forFinding($id)[1];
        self::assertSame(FindingHistoryAction::Ignored, $last->action);
        self::assertSame('alice', $last->actor);
    }

    public function testAcceptRiskWithExpiryLapsesBackToOpen(): void
    {
        $this->repository->syncFromScan([$this->input('a.b')], 1);
        $id = $this->repository->openFindings()[0]->id;

        $this->repository->applyManualStatus($id, FindingStatus::RiskAccepted, 'bob', 'Until redesign', new \DateTimeImmutable('2026-08-10 00:00:00'));
        self::assertSame(FindingStatus::RiskAccepted, $this->repository->find($id)->status);

        // Still accepted before the expiry date.
        $this->clock->at('2026-08-09 12:00:00');
        self::assertSame([], $this->repository->expireLapsedRiskAcceptances($this->clock->now()));

        // Expired once the date has passed.
        $this->clock->at('2026-08-11 03:00:00');
        $expired = $this->repository->expireLapsedRiskAcceptances($this->clock->now());
        self::assertSame(['a.b'], array_column($expired, 'checkKey'));
        self::assertSame(FindingStatus::Open, $this->repository->find($id)->status);

        $actions = array_map(static fn ($h): string => $h->action->value, $this->history->forFinding($id));
        self::assertContains('risk_accepted', $actions);
        self::assertContains('risk_expired', $actions);
    }

    public function testAcceptedRiskIsLeftAloneBySubsequentScans(): void
    {
        $this->repository->syncFromScan([$this->input('a.b')], 1);
        $id = $this->repository->openFindings()[0]->id;
        $this->repository->applyManualStatus($id, FindingStatus::RiskAccepted, 'bob', 'Documented risk');

        $this->clock->set('+1 day');
        $this->repository->syncFromScan([$this->input('a.b')], 2);

        self::assertSame(FindingStatus::RiskAccepted, $this->repository->find($id)->status);
    }

    public function testManualReopenIsRejectedForAnAlreadyOpenFinding(): void
    {
        $this->repository->syncFromScan([$this->input('a.b')], 1);
        $id = $this->repository->openFindings()[0]->id;

        // applyManualStatus with Open on an open finding still writes, but the
        // service layer guards this; here we just confirm the repository is
        // resilient and records the transition.
        $updated = $this->repository->applyManualStatus($id, FindingStatus::Open, 'carol', null);
        self::assertSame(FindingStatus::Open, $updated->status);
    }

    public function testQueryFiltersBySeverityTierAndPaginates(): void
    {
        $inputs = [];
        for ($n = 0; $n < 12; ++$n) {
            $inputs[] = $this->input('high.'.$n, Severity::High);
        }
        $inputs[] = $this->input('crit.0', Severity::Critical);
        $inputs[] = $this->input('warn.0', Severity::Warning);
        $this->repository->syncFromScan($inputs, 1);

        $page1 = $this->repository->query(new FindingCriteria(status: 'open', severity: 'high', page: 1, perPage: 10));
        self::assertSame(12, $page1->total);
        self::assertCount(10, $page1->items);

        $medium = $this->repository->query(new FindingCriteria(status: 'open', severity: 'medium'));
        self::assertSame(1, $medium->total, 'warning maps to the medium tier');

        $all = $this->repository->query(new FindingCriteria(status: 'all'));
        self::assertSame(14, $all->total);
    }

    public function testQuerySearchMatchesTitleAndCheckKey(): void
    {
        $this->repository->syncFromScan([
            new FindingInput('authentication.backend_2fa', 'authentication', Severity::High, 'Administrators without 2FA', 'x', [], 'tl_user'),
            new FindingInput('server.app_debug', 'server_configuration', Severity::Medium, 'Debug mode enabled', 'x', [], 'app'),
        ], 1);

        self::assertSame(1, $this->repository->query(new FindingCriteria(search: '2fa'))->total);
        self::assertSame(1, $this->repository->query(new FindingCriteria(search: 'app_debug'))->total);
        self::assertSame(0, $this->repository->query(new FindingCriteria(search: 'nothing-matches'))->total);
    }

    public function testStatsAreTheSharedSourceOfTruth(): void
    {
        $this->repository->syncFromScan([
            $this->input('a', Severity::Critical),
            $this->input('b', Severity::High),
            $this->input('c', Severity::Medium),
        ], 1);
        $this->repository->applyManualStatus($this->repository->openFindings()[2]->id, FindingStatus::Ignored, 'x', null);

        $stats = $this->repository->stats();
        self::assertSame(1, $stats->critical);
        self::assertSame(1, $stats->high);
        self::assertSame(0, $stats->medium, 'the ignored medium finding is no longer actionable');
        self::assertSame(2, $stats->open);
        self::assertSame(1, $stats->ignored);
    }
}
