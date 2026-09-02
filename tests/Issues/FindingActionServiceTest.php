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

namespace Vtinnovations\ContaoSecuritySuite\Tests\Issues;

use Doctrine\DBAL\Connection;
use PHPUnit\Framework\TestCase;
use Vtinnovations\ContaoSecuritySuite\Enum\FindingStatus;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Issues\FindingActionException;
use Vtinnovations\ContaoSecuritySuite\Issues\FindingActionService;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingHistoryRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingInput;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FrozenClock;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

final class FindingActionServiceTest extends TestCase
{
    private Connection $connection;
    private FrozenClock $clock;
    private FindingRepository $findings;
    private SecurityEventRepository $events;
    private FindingActionService $service;

    protected function setUp(): void
    {
        $this->connection = SqliteDatabase::create();
        $this->clock = new FrozenClock(new \DateTimeImmutable('2026-08-29 14:31:00'));
        $this->events = new SecurityEventRepository($this->connection, $this->clock);
        $this->findings = new FindingRepository($this->connection, $this->clock, new FindingHistoryRepository($this->connection, $this->clock));
        $this->service = new FindingActionService($this->findings, $this->events);

        $this->findings->syncFromScan([
            new FindingInput('csp.configuration', 'csp', Severity::Medium, 'CSP is Report-Only', 'x', [], 'tl_page'),
        ], 1);
    }

    private function findingId(): int
    {
        return $this->findings->openFindings()[0]->id;
    }

    public function testIgnoreEmitsAnAuditEvent(): void
    {
        $this->service->ignore($this->findingId(), 'admin', 'Handled elsewhere');

        $events = $this->events->recentEvents(10);
        self::assertSame('finding_ignored', $events[0]->type->value);
        self::assertSame('admin', $events[0]->metadata['actor']);
    }

    public function testAcceptRiskRequiresAReason(): void
    {
        $this->expectException(FindingActionException::class);
        $this->service->acceptRisk($this->findingId(), 'admin', '   ', null);
    }

    public function testAcceptRiskStoresExpiryAndAuditEvent(): void
    {
        $until = new \DateTimeImmutable('2026-09-30 00:00:00');
        $after = $this->service->acceptRisk($this->findingId(), 'admin', 'unsafe-inline required until redesign', $until);

        self::assertSame(FindingStatus::RiskAccepted, $after->status);
        self::assertEquals($until, $after->riskAcceptedUntil);
        self::assertSame('finding_risk_accepted', $this->events->recentEvents(1)[0]->type->value);
    }

    public function testReopenIsRejectedForAnOpenFinding(): void
    {
        $this->expectException(FindingActionException::class);
        $this->service->reopen($this->findingId(), 'admin', null);
    }

    public function testReopenBringsAnIgnoredFindingBack(): void
    {
        $id = $this->findingId();
        $this->service->ignore($id, 'admin', null);

        $after = $this->service->reopen($id, 'admin', 'Still relevant');

        self::assertSame(FindingStatus::Open, $after->status);
        self::assertSame('finding_reopened', $this->events->recentEvents(1)[0]->type->value);
    }

    public function testUnknownFindingRaisesADomainException(): void
    {
        $this->expectException(FindingActionException::class);
        $this->service->ignore(9999, 'admin', null);
    }
}
