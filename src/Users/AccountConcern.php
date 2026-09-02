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

use Vtinnovations\ContaoSecuritySuite\Enum\Severity;

/**
 * One backend account (or, for count-based concerns, the installation as a
 * whole) flagged by the administrator audit, with the reason and a cautious
 * severity.
 */
final readonly class AccountConcern
{
    public function __construct(
        public string $reasonKey,
        public Severity $severity,
        public string $subject,
        public string $detail,
        public ?int $accountId = null,
    ) {
    }
}
