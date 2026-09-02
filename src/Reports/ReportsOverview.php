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

use Vtinnovations\ContaoSecuritySuite\Enum\EventType;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\ScanRecord;
use Vtinnovations\ContaoSecuritySuite\Persistence\ScanRepository;

/**
 * Read-only builder for the Reports screen view model.
 */
final class ReportsOverview
{
    public function __construct(
        private readonly ReportBuilder $builder,
        private readonly ScanRepository $scans,
        private readonly FindingRepository $findings,
    ) {
    }

    public function build(ReportRequest $request): ReportsView
    {
        return new ReportsView(
            request: $request,
            report: $this->builder->build($request),
            scans: array_map(
                static fn (ScanRecord $s): array => [
                    'id' => $s->id,
                    'label' => \sprintf('#%d — %s%s', $s->id, $s->startedAt->format('d.m.Y H:i'), null !== $s->score ? ' (score '.$s->score.')' : ''),
                ],
                $this->scans->recentCompleted(30),
            ),
            categories: $this->findings->categoriesInUse(),
            families: EventType::implementedFamilies(),
        );
    }
}
