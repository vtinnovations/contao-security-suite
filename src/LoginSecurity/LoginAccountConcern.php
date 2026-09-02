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

use Vtinnovations\ContaoSecuritySuite\Enum\Severity;

/**
 * A backend account that warrants a look, with the concrete reason. Derived from
 * real tl_user data only — nothing here is inferred or invented.
 */
final readonly class LoginAccountConcern
{
    public function __construct(
        public string $username,
        public string $reasonKey,
        public Severity $severity,
        public bool $isAdmin,
        public ?\DateTimeImmutable $lastLogin,
    ) {
    }
}
