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

/**
 * Current finding counts by severity tier, for the compact donut visualisation.
 */
final readonly class FindingsBreakdown
{
    public function __construct(
        public int $critical = 0,
        public int $high = 0,
        public int $medium = 0,
        public int $low = 0,
    ) {
    }

    public function total(): int
    {
        return $this->critical + $this->high + $this->medium + $this->low;
    }

    /**
     * @return array<string, int> token => count, in display order
     */
    public function segments(): array
    {
        return [
            'critical' => $this->critical,
            'high' => $this->high,
            'warning' => $this->medium,
            'low' => $this->low,
        ];
    }
}
