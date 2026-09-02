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

use Vtinnovations\ContaoSecuritySuite\Persistence\EventRecord;

/**
 * The expanded view of one recorded security event. Sensitive metadata keys are
 * already excluded at write time; this view only re-orders what is safe to show.
 */
final readonly class EventDetailView
{
    /**
     * @param array<string, scalar|null> $safeMetadata
     */
    public function __construct(
        public EventRecord $event,
        public array $safeMetadata,
    ) {
    }
}
