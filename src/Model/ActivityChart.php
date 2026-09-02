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
 * The security activity chart for a single period.
 */
final readonly class ActivityChart
{
    /**
     * @param list<string>          $buckets x-axis labels
     * @param list<ActivitySeries>  $series
     */
    public function __construct(
        public DashboardRange $range,
        public array $buckets = [],
        public array $series = [],
    ) {
    }

    public function max(): int
    {
        $max = 0;

        foreach ($this->series as $series) {
            foreach ($series->values as $value) {
                $max = max($max, $value);
            }
        }

        return $max;
    }
}
