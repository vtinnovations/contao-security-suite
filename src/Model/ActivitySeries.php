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
 * One named series of the security activity chart (e.g. failed logins).
 */
final readonly class ActivitySeries
{
    /**
     * @param list<int> $values one value per x-axis bucket
     */
    public function __construct(
        public string $id,
        public string $labelKey,
        public string $token,
        public array $values = [],
    ) {
    }

    public function total(): int
    {
        return array_sum($this->values);
    }
}
