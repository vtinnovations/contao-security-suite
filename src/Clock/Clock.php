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

namespace Vtinnovations\ContaoSecuritySuite\Clock;

/**
 * Shared time source. Everything that needs "now" resolves it here so tests can
 * pin the moment instead of approximating it.
 */
interface Clock
{
    public function now(): \DateTimeImmutable;
}
