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

use Vtinnovations\ContaoSecuritySuite\Model\FindingsBreakdown;
use Vtinnovations\ContaoSecuritySuite\Model\ScanStatus;
use Vtinnovations\ContaoSecuritySuite\Model\SecurityScore;
use Vtinnovations\ContaoSecuritySuite\Model\TrendSeries;

/**
 * The dashboard data that comes from persisted audit scans and findings.
 */
final readonly class AuditSection
{
    /**
     * @param list<\Vtinnovations\ContaoSecuritySuite\Model\SecurityFinding> $findings
     */
    public function __construct(
        public SecurityScore $score,
        public TrendSeries $scoreTrend,
        public ScanStatus $scan,
        public array $findings,
        public FindingsBreakdown $findingsBreakdown,
        public ?FindingsBreakdown $previousFindingsBreakdown = null,
    ) {
    }
}
