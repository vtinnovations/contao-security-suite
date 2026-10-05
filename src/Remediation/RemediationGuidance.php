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

namespace Vtinnovations\ContaoSecuritySuite\Remediation;

/**
 * The concrete, per-installation guidance for a finding the Security Suite cannot
 * (fully) fix itself: the exact steps, built from live data, and the single most
 * useful place to go next (a deep link into the right Contao screen).
 *
 * `reason` is an optional translated sentence saying *why* the Suite cannot do
 * this itself — shown for the genuinely manual class.
 */
final readonly class RemediationGuidance
{
    /**
     * @param list<string> $instructions translated, concrete steps (never generic "do it manually")
     */
    public function __construct(
        public array $instructions = [],
        public ?string $assistUrl = null,
        public ?string $assistLabelKey = null,
        public ?string $reason = null,
        /** @var list<array{label: string, url: string}> deep links to the exact record (user, group, …) */
        public array $links = [],
    ) {
    }
}
