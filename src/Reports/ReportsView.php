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

namespace Vtinnovations\ContaoSecuritySuite\Reports;

/**
 * What the Reports screen renders: the selected report plus the selector state
 * (report type, mode, period, filters) and the option lists the form needs.
 */
final readonly class ReportsView
{
    /**
     * @param list<array{id: int, label: string}> $scans      completed scans for the "pick a scan" selector
     * @param list<string>                        $categories finding areas present, for the filter
     * @param list<string>                        $families   event families implemented, for the filter
     */
    public function __construct(
        public ReportRequest $request,
        public ReportView $report,
        public array $scans,
        public array $categories,
        public array $families,
    ) {
    }
}
