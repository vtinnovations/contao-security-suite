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

namespace Vtinnovations\ContaoSecuritySuite\Model;

use Vtinnovations\ContaoSecuritySuite\Enum\ScoreRating;

/**
 * The overall security score plus its per-domain breakdown.
 *
 * `total` is null until the first audit scan has run, or when the currently
 * implemented checks carry no scoring weight. `checkCount` and
 * `partialCoverage` let the UI say the score is based on the checks that exist
 * today rather than implying full product coverage.
 */
final readonly class SecurityScore
{
    /**
     * @param list<ScoreCategory> $categories
     */
    public function __construct(
        public ?int $total,
        public ?int $previousTotal,
        public ?\DateTimeImmutable $lastScan,
        public array $categories = [],
        public int $checkCount = 0,
        public bool $partialCoverage = true,
    ) {
    }

    public function hasScore(): bool
    {
        return null !== $this->total;
    }

    public function delta(): ?int
    {
        if (null === $this->total || null === $this->previousTotal) {
            return null;
        }

        return $this->total - $this->previousTotal;
    }

    public function rating(): ?ScoreRating
    {
        return null === $this->total ? null : ScoreRating::fromScore($this->total);
    }
}
