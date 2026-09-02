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

namespace Vtinnovations\ContaoSecuritySuite\Dashboard;

use Vtinnovations\ContaoSecuritySuite\Model\ActivityChartSet;
use Vtinnovations\ContaoSecuritySuite\Model\LoginIntelligence;

/**
 * The dashboard data that comes from persisted backend login events.
 */
final readonly class LoginSection
{
    /**
     * @param list<\Vtinnovations\ContaoSecuritySuite\Model\TargetedUsername> $targetedUsernames
     * @param list<\Vtinnovations\ContaoSecuritySuite\Model\AttackSource>     $attackSources
     */
    public function __construct(
        public ActivityChartSet $activity,
        public ?LoginIntelligence $loginIntelligence,
        public array $targetedUsernames,
        public array $attackSources,
        public int $failedLast24h,
        public int $failedLast7d,
        public int $failedLast30d,
        public int $successfulLast7d,
        public ?\DateTimeImmutable $monitoringSince,
    ) {
    }
}
