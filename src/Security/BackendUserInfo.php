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

use Vtinnovations\ContaoSecuritySuite\Enum\UsernameClassification;

/**
 * What is safely knowable about an attempted backend username.
 */
final readonly class BackendUserInfo
{
    public function __construct(
        public string $username,
        public ?int $id,
        public bool $exists,
        public bool $isAdmin,
        public bool $isDisabled,
    ) {
    }

    public static function unknown(string $username): self
    {
        return new self($username, null, false, false, false);
    }

    public function classification(): UsernameClassification
    {
        if (!$this->exists) {
            return UsernameClassification::Unknown;
        }

        return $this->isAdmin ? UsernameClassification::ValidAdministrator : UsernameClassification::ValidUser;
    }
}
