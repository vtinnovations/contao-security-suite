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
use Vtinnovations\ContaoSecuritySuite\Events\EventCsvExporter;
use Vtinnovations\ContaoSecuritySuite\Persistence\EventCriteria;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FrozenClock;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

final class EventCsvExporterTest extends TestCase
{
    private Connection $connection;
    private FrozenClock $clock;
    private EventCsvExporter $exporter;
    private SecurityEventRepository $events;

    protected function setUp(): void
    {
        $this->connection = SqliteDatabase::create();
        $this->clock = new FrozenClock(new \DateTimeImmutable('2026-08-29 12:00:00'));
        $this->events = new SecurityEventRepository($this->connection, $this->clock);
        $this->exporter = new EventCsvExporter($this->events);
    }

    private function csv(): string
    {
        return implode('', iterator_to_array($this->exporter->lines(EventCriteria::fromRequest(['range' => 'all'], $this->clock->now()))));
    }

    public function testExportsAHeaderAndOneRowPerEvent(): void
    {
        $this->events->recordFailedBackendLogin('admin', null, false, false, '203.0.113.9', 'curl/8', 'contao_backend');
        $this->events->recordSuccessfulBackendLogin('admin', 1, true, '10.0.0.1', 'Mozilla/5.0', 'contao_backend');

        $lines = array_values(array_filter(explode("\r\n", $this->csv()), static fn (string $l): bool => '' !== $l));

        self::assertStringStartsWith('"id","first_seen","last_seen"', $lines[0]);
        self::assertCount(3, $lines); // header + 2 events
    }

    public function testNeutralisesFormulaInjectionInEveryCell(): void
    {
        // A crafted username that a spreadsheet would treat as a formula.
        $this->events->recordFailedBackendLogin('=cmd|/c calc', null, false, false, '203.0.113.9', '+HYPERLINK("http://evil")', null);

        $rows = array_values(array_filter(explode("\r\n", $this->csv()), static fn (string $l): bool => '' !== $l));
        $cells = str_getcsv($rows[1], ',', '"', '');

        // The username and user-agent cells begin with a formula trigger and
        // must have been prefixed with a single quote.
        self::assertSame("'=cmd|/c calc", $cells[10]);
        self::assertSame('\'+HYPERLINK("http://evil")', $cells[14]);

        // No exported cell may still *start* with a formula trigger.
        foreach ($cells as $cell) {
            self::assertThat(
                '' === $cell || !\in_array($cell[0], ['=', '+', '-', '@'], true),
                self::isTrue(),
                'cell "'.$cell.'" starts with a formula trigger',
            );
        }
    }

    public function testExportRespectsTheActiveFilter(): void
    {
        $this->events->recordFailedBackendLogin('admin', null, false, false, '1.1.1.1', null, null);
        $this->events->recordSuccessfulBackendLogin('editor', 2, false, '2.2.2.2', null, null);

        $onlyFailures = implode('', iterator_to_array(
            $this->exporter->lines(EventCriteria::fromRequest(['range' => 'all', 'outcome' => 'failure'], $this->clock->now())),
        ));

        self::assertStringContainsString('admin', $onlyFailures);
        self::assertStringNotContainsString('editor', $onlyFailures);
    }

    public function testFilenameIsTimestamped(): void
    {
        self::assertSame('security-events-20260829-120000.csv', $this->exporter->filename($this->clock->now()));
    }
}
