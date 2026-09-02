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

namespace Vtinnovations\ContaoSecuritySuite\Enum;

/**
 * Period selector for the security activity chart.
 */
enum DashboardRange: string
{
    case Last24Hours = '24h';
    case Last7Days = '7d';
    case Last30Days = '30d';

    /** Number of buckets rendered on the x-axis for this range. */
    public function buckets(): int
    {
        return match ($this) {
            self::Last24Hours => 12,
            self::Last7Days => 7,
            self::Last30Days => 30,
        };
    }

    /** Total length of the range in seconds. */
    public function windowSeconds(): int
    {
        return match ($this) {
            self::Last24Hours => 86400,
            self::Last7Days => 7 * 86400,
            self::Last30Days => 30 * 86400,
        };
    }

    /** Width of one x-axis bucket in seconds (hourly-ish for 24h, daily for 7d/30d). */
    public function bucketSeconds(): int
    {
        return intdiv($this->windowSeconds(), $this->buckets());
    }

    public function isDefault(): bool
    {
        return self::Last7Days === $this;
    }
}
