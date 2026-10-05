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

/** Deterministic, administrator-readable weights for the local source score. */
final class ReputationScorer
{
    public const BACKEND_FAILURE = 1;
    public const PASSWORD_SPRAY = 12;
    public const PATH_PROBE = 3;
    public const BLOCKED_ATTEMPT = 2;
    public const FRONTEND_ABUSE = 4;
    public const DANGEROUS_UPLOAD = 30;
    public const AUTOMATIC_BLOCK = 10;
    public const CHALLENGE_FAILURE = 8;

    public function add(SourceReputation $profile, int $now, int $weight): int
    {
        return min(100, max(0, $profile->decayedScore($now) + max(0, $weight)));
    }

    public function highConfidence(SourceReputation $profile, bool $attackMode): bool
    {
        $count = $profile->pathProbes;
        $distinct = $profile->distinctProbeSignatures();

        return $attackMode
            ? $count >= 3 && $distinct >= 2
            : $count >= 5 && $distinct >= 3;
    }

    public function repeatOffender(SourceReputation $profile): bool
    {
        return $profile->automaticBlocks >= 2 || $profile->riskScore >= 70;
    }
}
