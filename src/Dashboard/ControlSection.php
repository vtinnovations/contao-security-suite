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

use Vtinnovations\ContaoSecuritySuite\Model\CspSummary;

/**
 * The dashboard's "Security controls" states and CSP preview, computed live
 * from configuration (cheap — no scan needed).
 */
final readonly class ControlSection
{
    /**
     * @param list<\Vtinnovations\ContaoSecuritySuite\Model\SecurityControl> $controls
     */
    public function __construct(
        public array $controls,
        public CspSummary $csp,
    ) {
    }
}
