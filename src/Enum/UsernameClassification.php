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
 * Whether a targeted username matches a real backend account. A valid
 * administrator username under attack should raise severity in later stages.
 */
enum UsernameClassification: string
{
    case Unknown = 'unknown';
    case ValidUser = 'valid_user';
    case ValidAdministrator = 'valid_administrator';

    public function token(): string
    {
        return match ($this) {
            self::Unknown => 'neutral',
            self::ValidUser => 'warning',
            self::ValidAdministrator => 'critical',
        };
    }
}
