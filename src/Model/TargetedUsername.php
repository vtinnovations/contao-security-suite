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

namespace Vtinnovations\ContaoSecuritySuite\Model;

use Vtinnovations\ContaoSecuritySuite\Enum\UsernameClassification;

final readonly class TargetedUsername
{
    public function __construct(
        public string $username,
        public int $attempts,
        public UsernameClassification $classification = UsernameClassification::Unknown,
    ) {
    }
}
