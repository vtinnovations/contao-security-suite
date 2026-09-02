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

namespace Vtinnovations\ContaoSecuritySuite\LoginSecurity;

/**
 * A recent successful backend login, as recorded. `device` is a coarse,
 * best-effort summary of the user agent (never the raw string), or null.
 */
final readonly class RecentSuccess
{
    public function __construct(
        public string $username,
        public \DateTimeImmutable $at,
        public ?string $ip,
        public bool $isAdmin,
        public ?string $device,
        public int $precedingFailures,
    ) {
    }

    public function followedFailures(): bool
    {
        return $this->precedingFailures > 0;
    }
}
