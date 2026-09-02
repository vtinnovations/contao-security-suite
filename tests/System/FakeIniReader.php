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

namespace Vtinnovations\ContaoSecuritySuite\Tests\System;

use Vtinnovations\ContaoSecuritySuite\System\PhpIniReader;

/**
 * A {@see PhpIniReader} whose values come from a fixture map rather than the
 * real php.ini, so the System checks can be tested against known runtime states.
 */
final class FakeIniReader extends PhpIniReader
{
    /**
     * @param array<string, bool|int|string> $values
     */
    public function __construct(private readonly array $values)
    {
    }

    public function bool(string $directive): bool
    {
        return (bool) ($this->values[$directive] ?? false);
    }

    public function string(string $directive): string
    {
        return (string) ($this->values[$directive] ?? '');
    }

    public function int(string $directive): int
    {
        return (int) ($this->values[$directive] ?? 0);
    }

    public function exists(string $directive): bool
    {
        return \array_key_exists($directive, $this->values);
    }
}
