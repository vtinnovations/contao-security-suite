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

namespace Vtinnovations\ContaoSecuritySuite\Tests\Events;

use Doctrine\DBAL\Connection;
use PHPUnit\Framework\TestCase;
use Vtinnovations\ContaoSecuritySuite\Enum\EventType;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Events\EventFeedService;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FrozenClock;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

final class EventFeedServiceTest extends TestCase
{
    private Connection $connection;
    private FrozenClock $clock;
    private SecurityEventRepository $events;
    private EventFeedService $service;

    protected function setUp(): void
    {
        $this->connection = SqliteDatabase::create();
        $this->clock = new FrozenClock(new \DateTimeImmutable('2026-08-29 12:00:00'));
        $this->events = new SecurityEventRepository($this->connection, $this->clock);
        $this->service = new EventFeedService($this->events, $this->clock);
    }

    public function testFreshInstallHasNoEventsAndAnEmptyState(): void
    {
        $view = $this->service->feed([]);

        self::assertFalse($view->hasAnyEvents);
        self::assertTrue($view->page->isEmpty());
        self::assertNull($view->monitoringSince);
    }

    public function testDetailRedactsCredentialShapedMetadataKeys(): void
    {
        // Even though writers never store these, the reader strips them anyway.
        $this->events->recordEvent(
            EventType::ScanCompleted,
            Severity::Info,
            'info',
            'scan',
            'Scan completed',
            ['checks' => 12, 'password' => 'should-not-appear', 'apiToken' => 'nope', 'durationMs' => 30],
        );
        $id = (int) $this->connection->fetchOne('SELECT id FROM tl_secsuite_event');

        $detail = $this->service->detail($id);

        self::assertNotNull($detail);
        self::assertArrayHasKey('checks', $detail->safeMetadata);
        self::assertArrayHasKey('durationMs', $detail->safeMetadata);
        self::assertArrayNotHasKey('password', $detail->safeMetadata);
        self::assertArrayNotHasKey('apiToken', $detail->safeMetadata);
    }

    public function testFamilyOptionsAlwaysIncludeTheImplementedFamilies(): void
    {
        $view = $this->service->feed([]);

        foreach (EventType::implementedFamilies() as $family) {
            self::assertContains($family, $view->families);
        }
    }

    public function testDeepLinkToAnOldEventWidensTheRangeToReachIt(): void
    {
        $this->clock->at('2026-01-01 09:00:00');
        $this->events->recordFailedBackendLogin('admin', null, false, false, '1.1.1.1', null, null);
        $id = (int) $this->connection->fetchOne('SELECT id FROM tl_secsuite_event');

        $this->clock->at('2026-08-29 12:00:00');
        $view = $this->service->feed(['event' => (string) $id]);

        self::assertNotNull($view->detail);
        self::assertSame($id, $view->detail->event->id);
        self::assertSame('all', $view->criteria->range);
    }
}
