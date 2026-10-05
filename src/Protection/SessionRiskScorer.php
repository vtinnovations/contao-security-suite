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

namespace Vtinnovations\ContaoSecuritySuite\Protection;

final class SessionRiskScorer
{
    /** @param array<string,mixed> $signals */
    public function score(?SourceReputation $profile, bool $challengePassed, bool $ipChanged, bool $fingerprintChanged, int $overlappingSessions, bool $attackMode): int
    {
        $score = $profile?->decayedScore(time()) ?? 0;
        if ($challengePassed) $score = max(0, $score - 10);
        if ($ipChanged) $score += 5;
        if ($fingerprintChanged) $score += 10;
        if ($ipChanged && $fingerprintChanged && null !== $profile && $profile->decayedScore(time()) >= 40) $score += 25;
        if ($overlappingSessions > 2) $score += 10;
        if ($attackMode) $score += 5;
        return max(0, min(100, $score));
    }
}
