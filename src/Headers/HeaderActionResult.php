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

namespace Vtinnovations\ContaoSecuritySuite\Headers;

use Vtinnovations\ContaoSecuritySuite\Csp\SiteRoot;

/**
 * The outcome of a state-changing header action for one website root.
 */
final readonly class HeaderActionResult
{
    public function __construct(
        public SiteRoot $root,
        public bool $wasNewlyEnabled,
    ) {
    }
}
