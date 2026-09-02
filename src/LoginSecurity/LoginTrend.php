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

namespace Vtinnovations\ContaoSecuritySuite\LoginSecurity;

use Vtinnovations\ContaoSecuritySuite\Enum\DashboardRange;

/**
 * Real login-activity trend for one range: failed and successful backend logins
 * per bucket (hourly for 24h, daily for 7d / 30d). Missing buckets are zero,
 * never interpolated.
 */
final readonly class LoginTrend
{
    /**
     * @param list<string> $labels
     * @param list<int>    $failed
     * @param list<int>    $successful
     */
    public function __construct(
        public DashboardRange $range,
        public array $labels,
        public array $failed,
        public array $successful,
    ) {
    }

    public function max(): int
    {
        return max(1, max([...$this->failed, ...$this->successful, 0]));
    }

    public function failedTotal(): int
    {
        return array_sum($this->failed);
    }

    public function successfulTotal(): int
    {
        return array_sum($this->successful);
    }

    public function isEmpty(): bool
    {
        return 0 === $this->failedTotal() && 0 === $this->successfulTotal();
    }
}
