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

/**
 * The centralised, validated Active Protection configuration (#9, #14).
 *
 * Built once per request from {@see \Vtinnovations\ContaoSecuritySuite\Settings\SecuritySuiteSettings::protectionConfig()},
 * so a change on the Settings screen genuinely changes what the backend-login
 * protection layer does. No protection threshold or duration is hard-coded
 * anywhere else.
 *
 * When Attack Mode is on the effective thresholds are divided by
 * {@see self::$attackModeFactor} (floored to a floor value) and the block
 * durations are multiplied by it — a stricter temporary profile, nothing more.
 */
final readonly class ProtectionConfig
{
    /**
     * @param list<string> $trustedSources exact IPs / CIDR ranges that bypass all automatic protection
     */
    public function __construct(
        public bool $enabled,
        public bool $autoBlock,
        public bool $attackMode,
        public int $attackModeFactor,
        public int $windowSeconds,
        public int $ipThreshold,
        public int $ipUsernameThreshold,
        public int $sprayThreshold,
        public int $firstBlockSeconds,
        public int $repeatBlockSeconds,
        public int $severeBlockSeconds,
        public array $trustedSources,
        public bool $distributedEnabled = true,
        public int $distributedWindowSeconds = 60,
        public int $distributedAccountAttempts = 20,
        public int $distributedSourceThreshold = 8,
        public int $distributedSprayTargets = 12,
        public int $distributedRouteThreshold = 20,
        public int $distributedSiteThreshold = 100,
    ) {
    }

    public function effectiveIpThreshold(): int
    {
        return $this->scaleDown($this->ipThreshold, 5);
    }

    public function effectiveIpUsernameThreshold(): int
    {
        return $this->scaleDown($this->ipUsernameThreshold, 3);
    }

    public function effectiveSprayThreshold(): int
    {
        return $this->scaleDown($this->sprayThreshold, 3);
    }

    public function effectiveDistributedAccountAttempts(): int
    {
        return $this->scaleDown($this->distributedAccountAttempts, 3);
    }

    public function effectiveDistributedSourceThreshold(): int
    {
        return $this->scaleDown($this->distributedSourceThreshold, 2);
    }

    public function effectiveDistributedSprayTargets(): int
    {
        return $this->scaleDown($this->distributedSprayTargets, 3);
    }

    public function effectiveDistributedRouteThreshold(): int
    {
        return $this->scaleDown($this->distributedRouteThreshold, 3);
    }

    public function effectiveDistributedSiteThreshold(): int
    {
        return $this->scaleDown($this->distributedSiteThreshold, 10);
    }

    /**
     * The block duration in seconds for an escalation tier (0 = first offence,
     * 1 = repeat, 2+ = severe), scaled up while Attack Mode is on.
     */
    public function blockSecondsForTier(int $priorAutoBlocks): int
    {
        $base = match (true) {
            $priorAutoBlocks <= 0 => $this->firstBlockSeconds,
            1 === $priorAutoBlocks => $this->repeatBlockSeconds,
            default => $this->severeBlockSeconds,
        };

        return $this->attackMode ? $base * $this->attackModeFactor : $base;
    }

    private function scaleDown(int $value, int $floor): int
    {
        if (!$this->attackMode) {
            return $value;
        }

        return max($floor, (int) ceil($value / $this->attackModeFactor));
    }
}
