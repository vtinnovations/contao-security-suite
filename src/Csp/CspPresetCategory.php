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

/**
 * The groups the CSP preset selector is organised into. Order here is the
 * display order on the screen.
 */
final class CspPresetCategory
{
    public const CORE = 'core';
    public const FONTS = 'fonts';
    public const MEDIA = 'media';
    public const ANALYTICS = 'analytics';
    public const MAPS = 'maps';
    public const FRAMES = 'frames';
    public const FRONTEND = 'frontend';

    /**
     * @return list<string>
     */
    public static function ordered(): array
    {
        return [self::CORE, self::FONTS, self::MEDIA, self::ANALYTICS, self::MAPS, self::FRAMES, self::FRONTEND];
    }
}
