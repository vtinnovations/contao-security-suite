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

/**
 * Dashboard summary of Content Security Policy configuration, from the native
 * Contao per-root fields and the Security Suite CSP module's own records.
 *
 * There are deliberately no violation counts here: the CSP module keeps
 * reporting and logging disabled, so there is no violation data to report and
 * showing a number would be fake.
 */
final readonly class CspSummary
{
    /**
     * @param list<array{label: string, mode: string, managed: bool}> $roots per-root CSP state
     */
    public function __construct(
        public string $modeKey,
        public bool $configured,
        public int $totalRoots,
        public int $enabledRoots,
        public int $enforcedRoots,
        public int $managedRoots,
        public array $roots = [],
        public ?string $targetModule = null,
    ) {
    }
}
