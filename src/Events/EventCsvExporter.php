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

namespace Vtinnovations\ContaoSecuritySuite\Events;

use Vtinnovations\ContaoSecuritySuite\Persistence\EventCriteria;
use Vtinnovations\ContaoSecuritySuite\Persistence\EventRecord;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;

/**
 * Streams the currently filtered event set as CSV.
 *
 *  - only the query-matching rows are exported (the same {@see EventCriteria}
 *    the screen shows), up to a hard safety cap;
 *  - every cell is guarded against CSV formula injection (a leading =, +, -, @,
 *    tab or CR gets a `'` prefix);
 *  - no secrets: the export columns are a fixed safe subset, user agent and IP
 *    included but never metadata blobs or credentials (which are never stored).
 */
final class EventCsvExporter
{
    private const COLUMNS = [
        'id', 'first_seen', 'last_seen', 'occurrences', 'type', 'family', 'severity',
        'outcome', 'source', 'title', 'username', 'user_exists', 'target_is_admin', 'ip', 'user_agent',
    ];

    public function __construct(private readonly SecurityEventRepository $events)
    {
    }

    public function filename(\DateTimeImmutable $now): string
    {
        return 'security-events-'.$now->format('Ymd-His').'.csv';
    }

    /**
     * @return iterable<string> CSV lines, each already terminated with CRLF
     */
    public function lines(EventCriteria $criteria): iterable
    {
        yield $this->line(self::COLUMNS);

        foreach ($this->events->stream($criteria) as $event) {
            yield $this->line($this->row($event));
        }
    }

    /**
     * @return list<string>
     */
    private function row(EventRecord $event): array
    {
        return [
            (string) $event->id,
            $event->firstSeen->format(\DateTimeInterface::ATOM),
            $event->lastSeen->format(\DateTimeInterface::ATOM),
            (string) $event->occurrences,
            $event->type->value,
            $event->type->family(),
            $event->severity->value,
            $event->outcome,
            $event->source,
            $event->title,
            (string) ($event->username ?? ''),
            $event->username ? ($event->targetExists ? 'yes' : 'no') : '',
            $event->username ? ($event->targetIsAdmin ? 'yes' : 'no') : '',
            (string) ($event->ip ?? ''),
            (string) ($event->userAgent ?? ''),
        ];
    }

    /**
     * @param list<string> $cells
     */
    private function line(array $cells): string
    {
        $escaped = array_map(function (string $cell): string {
            $cell = $this->neutralise($cell);
            $cell = str_replace('"', '""', $cell);

            return '"'.$cell.'"';
        }, $cells);

        return implode(',', $escaped)."\r\n";
    }

    private function neutralise(string $value): string
    {
        // Strip control characters that spreadsheets treat as row/cell breaks or
        // that begin a formula, then prefix a leading formula trigger with '.
        $value = preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F]/', '', $value) ?? '';

        if ('' !== $value && \in_array($value[0], ['=', '+', '-', '@', "\t", "\r"], true)) {
            return "'".$value;
        }

        return $value;
    }
}
