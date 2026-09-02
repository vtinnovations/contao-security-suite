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
 * One weighted domain of the overall security score.
 *
 *  - monitored = false : no check covers this domain yet ("Not monitored yet").
 *  - monitored = true, score = null : only informational checks cover it, so
 *    there is no numeric verdict.
 */
final readonly class ScoreCategory
{
    public function __construct(
        public string $id,
        public string $labelKey,
        public ?int $score,
        public ?string $targetModule = null,
        public ?int $previousScore = null,
        public bool $monitored = true,
    ) {
    }

    public function rating(): ?ScoreRating
    {
        return null === $this->score ? null : ScoreRating::fromScore($this->score);
    }

    public function delta(): ?int
    {
        if (null === $this->score || null === $this->previousScore) {
            return null;
        }

        return $this->score - $this->previousScore;
    }
}
