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
use Vtinnovations\ContaoSecuritySuite\Persistence\ResultPage;

/**
 * Everything the Events monitor screen renders.
 */
final readonly class EventFeedView
{
    /**
     * @param ResultPage<\Vtinnovations\ContaoSecuritySuite\Persistence\EventRecord> $page
     * @param list<string>                                                           $families
     * @param list<string>                                                           $sources
     */
    public function __construct(
        public EventCriteria $criteria,
        public ResultPage $page,
        public array $families,
        public array $sources,
        public bool $hasAnyEvents,
        public ?\DateTimeImmutable $monitoringSince,
        public ?EventDetailView $detail = null,
    ) {
    }
}
