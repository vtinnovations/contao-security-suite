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
 * Everything the Active Protection UI renders (Login Security panel + Blocked
 * Sources table, and the compact Dashboard status). Real data only.
 */
final readonly class ProtectionView
{
    /**
     * @param list<IpBlockRecord> $activeBlocks
     * @param list<IpBlockRecord> $recentAutoBlocks
     * @param list<DistributedAttackCampaign> $distributedCampaigns
     */
    public function __construct(
        public bool $pro,
        public bool $enabled,
        public bool $autoBlock,
        public bool $attackMode,
        public int $trustedCount,
        public int $activeBlockCount,
        public int $blocksLast24h,
        public array $activeBlocks,
        public array $recentAutoBlocks,
        public int $suspiciousSourceCount,
        public ?string $currentAdminIp,
        public bool $currentAdminIpTrusted,
        public bool $storeAvailable,
        /** @var list<SourceReputation> */
        public array $reputations = [],
        /** @var list<string> */
        public array $trustedSources = [],
        public int $attacksLast24h = 0,
        public int $probesLast24h = 0,
        public int $dangerousUploadsLast24h = 0,
        public int $repeatOffenders = 0,
        public bool $notificationsEnabled = false,
        public bool $lockdownActive = false,
        public ?int $lockdownExpiresAt = null,
        /** @var list<BackendSessionRecord> */
        public array $activeSessions = [],
        /** @var array{enabled: bool, provider: string, configured: bool, capabilities: array<string, bool>} */
        public array $externalStatus = [],
        /** @var list<ExternalEnforcementRecord> */
        public array $externalBlocks = [],
        /** @var list<ThreatIntelligenceRecord> */
        public array $intelligence = [],
        public array $distributedCampaigns = [],
        public ?ClientIpResolution $currentRequestSource = null,
        public ?ClientIpDiagnostic $diagnostic = null,
    ) {
    }

    public function statusKey(): string
    {
        return match (true) {
            !$this->pro => 'free',
            !$this->enabled => 'off',
            $this->attackMode => 'attack_mode',
            default => 'on',
        };
    }

    public function hasActiveBlocks(): bool
    {
        return [] !== $this->activeBlocks;
    }
}
