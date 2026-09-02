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

namespace Vtinnovations\ContaoSecuritySuite\LoginSecurity;

use Vtinnovations\ContaoSecuritySuite\Security\BackendUserSnapshot;

/**
 * The complete, presentation-ready view model for the Login Security screen.
 * Every number derives from recorded backend login events or current tl_user
 * data; where there is nothing, the value is a real zero and the screen shows an
 * empty state.
 */
final readonly class LoginSecurityView
{
    /**
     * @param list<\Vtinnovations\ContaoSecuritySuite\LoginIntelligence\LoginThreat> $clusters
     * @param list<string>                                                           $clusterAssessments parallel to $clusters
     * @param list<TargetedAccount>                                                  $targetedAccounts
     * @param list<SourceAddress>                                                    $sources
     * @param array<string, LoginTrend>                                              $trends
     * @param list<RecentSuccess>                                                    $recentSuccesses
     * @param list<SuspiciousSuccess>                                                $suspiciousSuccesses
     * @param list<LoginAccountConcern>                                              $accountConcerns
     */
    public function __construct(
        public int $failed24h,
        public int $failed3d,
        public int $failed7d,
        public int $failed30d,
        public int $successful7d,
        public int $successful30d,
        public int $uniqueAttackingIps,
        public int $usernamesTargeted,
        public int $validUsersTargeted,
        public int $adminUsernamesTargeted,
        public array $clusters,
        public array $clusterAssessments,
        public array $targetedAccounts,
        public array $sources,
        public array $trends,
        public array $recentSuccesses,
        public array $suspiciousSuccesses,
        public BackendUserSnapshot $userSnapshot,
        public array $accountConcerns,
        public LoginProtectionStatus $protection,
        public ?\DateTimeImmutable $monitoringSince,
        public \DateTimeImmutable $generatedAt,
    ) {
    }

    public function hasActivity(): bool
    {
        return $this->failed30d > 0 || $this->successful30d > 0;
    }

    public function hasFailedLogins(): bool
    {
        return $this->failed30d > 0;
    }

    public function suspiciousClusterCount(): int
    {
        return \count($this->clusters);
    }
}
