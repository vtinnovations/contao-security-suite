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

namespace Vtinnovations\ContaoSecuritySuite\Enum;

/**
 * The deterministic classification of a suspicious login cluster. Wording stays
 * cautious ("Possible ...") — none of these assert that a credential was
 * compromised.
 */
enum LoginThreatKind: string
{
    /** Many failures against one username from one or two source addresses. */
    case BruteForce = 'brute_force';

    /** Many failures against one username spread across several source addresses. */
    case CredentialStuffing = 'credential_stuffing';

    /** One source address trying many different usernames. */
    case PasswordSpraying = 'password_spraying';

    public function assessmentKey(): string
    {
        return match ($this) {
            self::BruteForce => 'bruteForce',
            self::CredentialStuffing => 'credentialStuffing',
            self::PasswordSpraying => 'passwordSpraying',
        };
    }
}
