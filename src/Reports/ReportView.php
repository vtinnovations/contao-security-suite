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
 * A finished report: a title, the window it covers, the mode, and a list of
 * pre-aggregated {@see ReportSection}s. No aggregation happens downstream — the
 * screen, the print view and the CSV exporter only render this.
 */
final readonly class ReportView
{
    /**
     * @param list<ReportSection>                                         $sections
     * @param list<array{framework: string, reference: string, evidence: string}> $compliance
     */
    public function __construct(
        public ReportType $type,
        public string $title,
        public string $mode,
        public ReportPeriod $period,
        public \DateTimeImmutable $generatedAt,
        public string $organisation,
        public array $sections,
        public array $compliance,
    ) {
    }

    public function isEmpty(): bool
    {
        foreach ($this->sections as $section) {
            if ([] !== $section->rows) {
                return false;
            }
        }

        return true;
    }
}
