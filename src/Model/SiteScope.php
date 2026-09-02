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
 * A selectable website root for per-site security posture. The dashboard is
 * built around this from the start so it is never hard-coded to one domain,
 * even though per-root scanning is not implemented yet.
 */
final readonly class SiteScope
{
    public function __construct(
        public string $id,
        public string $label,
        public ?int $score = null,
        public bool $isAll = false,
    ) {
    }
}
