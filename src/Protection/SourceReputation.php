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

/** A bounded, operational source profile. It never contains credentials or form bodies. */
final readonly class SourceReputation
{
    /**
     * @param list<string> $targetedUsernames
     * @param array<string,int> $probeSignatures
     */
    public function __construct(
        public int $id,
        public string $ip,
        public int $firstSeen,
        public int $lastSeen,
        public int $backendFailures,
        public int $passwordSprays,
        public int $pathProbes,
        public int $blockedAttempts,
        public int $frontendAbuseEvents,
        public int $dangerousUploadAttempts,
        public int $automaticBlocks,
        public int $riskScore,
        public string $lastReason,
        public array $targetedUsernames = [],
        public array $probeSignatures = [],
    ) {
    }

    public function decayedScore(int $now): int
    {
        if ($this->lastSeen <= 0 || $now <= $this->lastSeen) {
            return $this->riskScore;
        }

        // A 24-hour half-life keeps recent behaviour meaningful without making
        // an old, harmless visit a permanent verdict.
        return max(0, min(100, (int) round($this->riskScore * pow(0.5, ($now - $this->lastSeen) / 86400))));
    }

    public function distinctProbeSignatures(): int
    {
        return count(array_filter($this->probeSignatures, static fn (int $count): bool => $count > 0));
    }
}
