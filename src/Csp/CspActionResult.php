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

namespace Vtinnovations\ContaoSecuritySuite\Csp;

use Vtinnovations\ContaoSecuritySuite\Enum\EventType;

/**
 * The outcome of a completed CSP administrative action (apply / disable /
 * restore). Carries what changed so the controller can craft the confirmation
 * message and the caller can see the compiled policy.
 */
final readonly class CspActionResult
{
    public function __construct(
        public EventType $event,
        public SiteRoot $rootBefore,
        public string $newPolicy,
        public bool $wasNewlyEnabled,
        public ?CspBuildResult $buildResult = null,
    ) {
    }
}
