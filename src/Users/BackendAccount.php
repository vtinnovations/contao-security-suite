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

namespace Vtinnovations\ContaoSecuritySuite\Users;

/**
 * One Contao backend account, read from non-sensitive tl_user columns only
 * (never the password hash or the 2FA secret). Timestamps are null when Contao
 * stored 0, so a caller never presents an invented date.
 */
final readonly class BackendAccount
{
    /**
     * @param list<int> $groupIds
     */
    public function __construct(
        public int $id,
        public string $username,
        public string $name,
        public bool $isAdmin,
        public bool $isDisabled,
        public bool $hasTwoFactor,
        public bool $isActive,
        public string $inherit,
        public array $groupIds,
        public ?\DateTimeImmutable $lastLogin,
        public ?\DateTimeImmutable $createdAt,
        public bool $passwordChangeRequested,
        public bool $locked,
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

    public function displayName(): string
    {
        return '' !== $this->name ? $this->name : $this->username;
    }
}
