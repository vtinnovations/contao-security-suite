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

namespace Vtinnovations\ContaoSecuritySuite\Tests\Fixtures;

use Vtinnovations\ContaoSecuritySuite\Clock\Clock;

final class FrozenClock implements Clock
{
    public function __construct(private \DateTimeImmutable $now = new \DateTimeImmutable('2026-08-29 09:32:00'))
    {
    }

    public function now(): \DateTimeImmutable
    {
        return $this->now;
    }

    public function set(string $modifier): void
    {
        $this->now = $this->now->modify($modifier);
    }

    public function at(string $absolute): void
    {
        $this->now = new \DateTimeImmutable($absolute);
    }
}
