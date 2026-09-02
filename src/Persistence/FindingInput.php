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

namespace Vtinnovations\ContaoSecuritySuite\Persistence;

use Vtinnovations\ContaoSecuritySuite\Enum\RemediationType;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;

/**
 * A finding a check wants persisted. The repository turns this into an
 * insert, an update of an existing open finding, or the reopening of a
 * previously resolved one — keyed by {@see self::$checkKey}.
 */
final readonly class FindingInput
{
    /**
     * @param list<string> $evidence
     */
    public function __construct(
        public string $checkKey,
        public string $category,
        public Severity $severity,
        public string $title,
        public string $summary,
        public array $evidence = [],
        public ?string $affectedComponent = null,
        public RemediationType $remediationType = RemediationType::Manual,
        public int $scoreWeight = 0,
    ) {
    }
}
