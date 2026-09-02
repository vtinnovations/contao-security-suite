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

namespace Vtinnovations\ContaoSecuritySuite\Settings;

/**
 * The value shape of a Security Suite setting. Drives parsing, validation and
 * how the Settings screen renders the control.
 */
enum SettingType: string
{
    case Bool = 'bool';
    case Int = 'int';
    case Enum = 'enum';
    case Text = 'text';
    /** A newline-separated list of project-relative filesystem paths. */
    case Paths = 'paths';
}
