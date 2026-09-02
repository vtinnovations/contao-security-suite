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

namespace Vtinnovations\ContaoSecuritySuite\Issues;

use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRecord;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationFindingView;

/**
 * The expanded view of one finding: the record itself, its lifecycle history,
 * the recommended-action / remediation guidance and — when the finding is
 * backed by a real remediation handler — the remediation section (#24).
 */
final readonly class FindingDetailView
{
    /**
     * @param list<\Vtinnovations\ContaoSecuritySuite\Persistence\FindingHistoryRecord> $history
     */
    public function __construct(
        public FindingRecord $finding,
        public array $history,
        public string $recommendedActionKey,
        public bool $riskAcceptanceLapsed,
        public ?RemediationFindingView $remediation = null,
    ) {
    }
}
