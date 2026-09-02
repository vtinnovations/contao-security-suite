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

use Vtinnovations\ContaoSecuritySuite\Enum\UsernameClassification;

/**
 * A username that failed backend logins targeted, with the full local detail
 * the Login Security screen shows. Account validity / administrator status is
 * re-resolved against the current tl_user state, not frozen at attack time.
 */
final readonly class TargetedAccount
{
    public function __construct(
        public string $username,
        public int $attempts,
        public int $distinctIps,
        public UsernameClassification $classification,
        public \DateTimeImmutable $firstSeen,
        public \DateTimeImmutable $lastSeen,
    ) {
    }

    public function exists(): bool
    {
        return UsernameClassification::Unknown !== $this->classification;
    }

    public function isAdministrator(): bool
    {
        return UsernameClassification::ValidAdministrator === $this->classification;
    }
}
