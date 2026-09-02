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
 * Row-level backend account facts, read straight from tl_user (never the
 * password hash or secret). `lastLogin` is Contao's own value; it is null when
 * the account has never logged in (stored as 0) so callers never present an
 * invented timestamp.
 */
final readonly class BackendUserProfile
{
    public function __construct(
        public int $id,
        public string $username,
        public bool $isAdmin,
        public bool $isDisabled,
        public bool $hasTwoFactor,
        public bool $isActive,
        public ?\DateTimeImmutable $lastLogin,
        public ?\DateTimeImmutable $createdAt,
    ) {
    }

    public function neverLoggedIn(): bool
    {
        return null === $this->lastLogin;
    }

    public function dormantSince(\DateTimeImmutable $cutoff): bool
    {
        return null !== $this->lastLogin && $this->lastLogin < $cutoff;
    }
}
