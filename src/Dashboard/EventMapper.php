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

namespace Vtinnovations\ContaoSecuritySuite\Dashboard;

use Vtinnovations\ContaoSecuritySuite\Model\SecurityEvent;
use Vtinnovations\ContaoSecuritySuite\Persistence\EventRecord;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;

/**
 * Maps persisted {@see EventRecord}s to the dashboard's {@see SecurityEvent}
 * view model for the "Recent Security Events" list and the security timeline.
 * Only real recorded events are ever returned.
 */
final class EventMapper
{
    public function __construct(private readonly SecurityEventRepository $events)
    {
    }

    /**
     * @return list<SecurityEvent>
     */
    public function recent(int $limit = 8): array
    {
        return array_map($this->toModel(...), $this->events->recentEvents($limit));
    }

    /**
     * @return list<SecurityEvent>
     */
    public function timeline(\DateTimeImmutable $since, int $limit = 25): array
    {
        return array_map($this->toModel(...), $this->events->recentEvents($limit, $since));
    }

    private function toModel(EventRecord $record): SecurityEvent
    {
        $detail = $record->occurrences > 1
            ? \sprintf('%d occurrences between %s and %s', $record->occurrences, $record->firstSeen->format('d.m. H:i'), $record->lastSeen->format('d.m. H:i'))
            : null;

        return new SecurityEvent(
            id: (string) $record->id,
            timestamp: $record->lastSeen,
            type: $record->type,
            severity: $record->severity,
            title: $record->title,
            detail: $detail,
            username: $record->username,
            ip: $record->ip,
            source: $record->source,
            metadata: $record->metadata,
        );
    }
}
