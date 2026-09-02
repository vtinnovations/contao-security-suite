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
 * How a finding can be remediated. Stage 2 is monitor + audit only, so nothing
 * is ever {@see self::Automatic} yet.
 */
enum RemediationType: string
{
    case None = 'none';
    case Manual = 'manual';
    case Guided = 'guided';
    case Automatic = 'automatic';

    public function isAvailable(): bool
    {
        return self::None !== $this;
    }
}
