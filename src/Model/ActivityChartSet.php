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

namespace Vtinnovations\ContaoSecuritySuite\Model;

use Vtinnovations\ContaoSecuritySuite\Enum\DashboardRange;

/**
 * The security activity chart pre-rendered for every selectable period, so the
 * period selector can switch client-side without a request.
 */
final readonly class ActivityChartSet
{
    /**
     * @param array<string, ActivityChart> $charts keyed by DashboardRange value
     */
    public function __construct(
        public array $charts = [],
    ) {
    }

    public function get(DashboardRange $range): ?ActivityChart
    {
        return $this->charts[$range->value] ?? null;
    }

    /**
     * @return list<ActivityChart>
     */
    public function all(): array
    {
        return array_values($this->charts);
    }
}
