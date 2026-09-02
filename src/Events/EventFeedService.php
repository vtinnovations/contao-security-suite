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

use Vtinnovations\ContaoSecuritySuite\Clock\Clock;
use Vtinnovations\ContaoSecuritySuite\Enum\EventType;
use Vtinnovations\ContaoSecuritySuite\Persistence\EventCriteria;
use Vtinnovations\ContaoSecuritySuite\Persistence\EventRecord;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;

/**
 * Read side of the Events monitor: the filtered, paginated feed and the
 * single-event detail. Only real recorded events are ever returned.
 */
final class EventFeedService
{
    /**
     * Metadata keys that must never be surfaced even if somehow present. The
     * writers already never store credentials; this is defence in depth.
     */
    private const REDACTED_KEYS = ['password', 'passwd', 'pwd', 'token', 'secret', 'authorization', 'cookie', 'session', 'apikey', 'api_key'];

    public function __construct(
        private readonly SecurityEventRepository $events,
        private readonly Clock $clock,
    ) {
    }

    /**
     * @param array<string, mixed> $requestQuery raw backend request query
     */
    public function feed(array $requestQuery): EventFeedView
    {
        $criteria = EventCriteria::fromRequest($requestQuery, $this->clock->now());
        $monitoringSince = $this->events->earliestEventTime();

        return new EventFeedView(
            criteria: $criteria,
            page: $this->events->paginate($criteria),
            families: $this->families(),
            sources: $this->events->distinctSources(),
            hasAnyEvents: null !== $monitoringSince,
            monitoringSince: $monitoringSince,
            detail: null !== $criteria->eventId ? $this->detail($criteria->eventId) : null,
        );
    }

    public function detail(int $eventId): ?EventDetailView
    {
        $event = $this->events->find($eventId);

        if (null === $event) {
            return null;
        }

        return new EventDetailView($event, $this->safeMetadata($event));
    }

    /**
     * @return list<string>
     */
    private function families(): array
    {
        $present = [];

        foreach ($this->events->distinctEventTypes() as $value) {
            $type = EventType::tryFrom($value);

            if (null !== $type) {
                $present[$type->family()] = true;
            }
        }

        $families = array_values(array_unique([...EventType::implementedFamilies(), ...array_keys($present)]));
        sort($families);

        return $families;
    }

    /**
     * @return array<string, scalar|null>
     */
    private function safeMetadata(EventRecord $event): array
    {
        $safe = [];

        foreach ($event->metadata as $key => $value) {
            $lowerKey = strtolower((string) $key);

            foreach (self::REDACTED_KEYS as $needle) {
                if (str_contains($lowerKey, $needle)) {
                    continue 2;
                }
            }

            if (\is_scalar($value) || null === $value) {
                $safe[(string) $key] = $value;
            }
        }

        return $safe;
    }
}
