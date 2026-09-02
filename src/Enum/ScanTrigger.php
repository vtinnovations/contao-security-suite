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
 * What initiated a security scan.
 */
enum ScanTrigger: string
{
    case Manual = 'manual';
    case Cli = 'cli';
    case Scheduled = 'scheduled';
    case System = 'system';
}
