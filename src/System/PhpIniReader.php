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

namespace Vtinnovations\ContaoSecuritySuite\System;

/**
 * A thin, testable wrapper over php.ini reads. Overridable so the runtime checks
 * can be unit-tested without mutating the real PHP configuration.
 */
class PhpIniReader
{
    public function bool(string $directive): bool
    {
        return filter_var(ini_get($directive), FILTER_VALIDATE_BOOL);
    }

    public function string(string $directive): string
    {
        $value = ini_get($directive);

        return false === $value ? '' : (string) $value;
    }

    public function int(string $directive): int
    {
        return (int) ini_get($directive);
    }

    public function exists(string $directive): bool
    {
        return false !== ini_get($directive) || \array_key_exists($directive, ini_get_all());
    }
}
