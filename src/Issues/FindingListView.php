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

use Vtinnovations\ContaoSecuritySuite\Persistence\FindingCriteria;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingStats;
use Vtinnovations\ContaoSecuritySuite\Persistence\ResultPage;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationCounts;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationPlan;

/**
 * Everything the Security Issues screen renders: the active filter, one page of
 * findings, the shared counts (#12), the category options for the filter and
 * the monitoring-start date for the empty state.
 */
final readonly class FindingListView
{
    /**
     * @param ResultPage<\Vtinnovations\ContaoSecuritySuite\Persistence\FindingRecord> $page
     * @param list<array{value: string, labelKey: string}>                             $categoryOptions
     */
    public function __construct(
        public FindingCriteria $criteria,
        public ResultPage $page,
        public FindingStats $stats,
        public array $categoryOptions,
        public bool $hasAnyFindings,
        public ?\DateTimeImmutable $monitoringSince,
        public ?FindingDetailView $detail = null,
        public ?RemediationCounts $remediation = null,
        public ?RemediationPlan $plan = null,
        /**
         * Per-finding row remediation hint (#20), keyed by finding id.
         *
         * @var array<int, array{class: string, fixable: bool, labelKey: ?string, assistUrl: ?string, assistLabelKey: ?string}>
         */
        public array $rowRemediation = [],
    ) {
    }
}
