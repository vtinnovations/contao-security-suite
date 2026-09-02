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

namespace Vtinnovations\ContaoSecuritySuite\Security;

/**
 * A point-in-time inventory of backend users, computed from tl_user.
 */
final readonly class BackendUserSnapshot
{
    public function __construct(
        public int $total,
        public int $active,
        public int $disabled,
        public int $admins,
        public int $activeAdmins,
        public int $twoFactorUsers,
        public int $activeTwoFactorUsers,
        public int $activeTwoFactorAdmins,
        public bool $enforceBackendTwoFactor,
        public bool $available,
    ) {
    }

    public static function unavailable(bool $enforce): self
    {
        return new self(0, 0, 0, 0, 0, 0, 0, 0, $enforce, false);
    }

    public function activeAdminsWithoutTwoFactor(): int
    {
        return max(0, $this->activeAdmins - $this->activeTwoFactorAdmins);
    }

    public function activeUsersWithoutTwoFactor(): int
    {
        return max(0, $this->active - $this->activeTwoFactorUsers);
    }

    public function twoFactorCoveragePercent(): int
    {
        return $this->active > 0 ? (int) round($this->activeTwoFactorUsers / $this->active * 100) : 0;
    }
}
