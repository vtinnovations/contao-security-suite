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

namespace Vtinnovations\ContaoSecuritySuite\Persistence;

/**
 * What one scan changed in the finding store. The scan runner turns opened /
 * reopened / resolved transitions into security events.
 */
final readonly class FindingSyncResult
{
    /**
     * @param list<string> $opened   check keys of newly created findings
     * @param list<string> $reopened check keys of previously resolved findings that recurred
     * @param list<string> $resolved check keys of findings no longer detected
     */
    public function __construct(
        public array $opened = [],
        public array $reopened = [],
        public array $resolved = [],
    ) {
    }
}
