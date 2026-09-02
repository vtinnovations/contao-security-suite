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

namespace Vtinnovations\ContaoSecuritySuite\Csp;

/**
 * Outcome of parsing the advanced "Additional CSP rules" field. Error codes are
 * `type:detail` strings the screen turns into readable, actionable messages.
 */
final readonly class CspRuleParseResult
{
    /**
     * @param list<string> $errors
     */
    public function __construct(
        public CspDirectiveSet $directiveSet,
        public array $errors,
    ) {
    }

    public function isValid(): bool
    {
        return [] === $this->errors;
    }
}
