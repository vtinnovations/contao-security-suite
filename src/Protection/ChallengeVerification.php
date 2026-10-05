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

namespace Vtinnovations\ContaoSecuritySuite\Protection;

final readonly class ChallengeVerification
{
    private function __construct(public bool $passed, public bool $blocked = false)
    {
    }

    public static function passed(): self
    {
        return new self(true);
    }

    public static function failed(bool $blocked = false): self
    {
        return new self(false, $blocked);
    }
}
