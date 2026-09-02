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

use Vtinnovations\ContaoSecuritySuite\Model\DashboardData;

/**
 * What the dashboard template receives: the raw {@see DashboardData} for direct
 * field access, plus a `charts` structure of pre-computed inline-SVG geometry so
 * no chart maths happens in Twig.
 */
final readonly class DashboardView
{
    /**
     * @param array<string, mixed> $charts
     */
    public function __construct(
        public DashboardData $data,
        public array $charts,
        public string $generatedAt,
    ) {
    }
}
