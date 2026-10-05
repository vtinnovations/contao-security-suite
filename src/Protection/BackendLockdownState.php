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

final readonly class BackendLockdownState
{
    public function __construct(public bool $active, public int $enabledAt = 0, public ?int $expiresAt = null, public ?string $actor = null)
    {
    }

    public function isActive(int $now): bool
    {
        return $this->active && (null === $this->expiresAt || $this->expiresAt > $now);
    }
}
