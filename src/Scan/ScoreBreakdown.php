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

namespace Vtinnovations\ContaoSecuritySuite\Scan;

/**
 * The result of {@see ScoringService}: an overall 0-100 score plus a per-domain
 * breakdown. `total` is null when no scoring-weighted check ran (there is not
 * yet enough data to responsibly produce a number).
 */
final readonly class ScoreBreakdown
{
    /**
     * @param array<string, int|null> $categoryScores   domain id => 0-100 score, or null for a domain with only informational checks
     * @param array<string, bool>     $categoryMonitored domain id => whether any check covered it
     */
    public function __construct(
        public ?int $total,
        public int $possibleWeight,
        public int $scoredCheckCount,
        public int $implementedCheckCount,
        public array $categoryScores,
        public array $categoryMonitored,
    ) {
    }

    public function hasScore(): bool
    {
        return null !== $this->total;
    }
}
