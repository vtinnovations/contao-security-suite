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

namespace Vtinnovations\ContaoSecuritySuite\Remediation;

/**
 * Open / auto-fixable / manual finding counts for one scope (#31).
 */
final readonly class RemediationCounts
{
    public function __construct(
        public int $open,
        public int $autoFixable,
        public int $manual,
    ) {
    }

    public function hasAutoFixable(): bool
    {
        return $this->autoFixable > 0;
    }
}
