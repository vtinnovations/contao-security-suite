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

namespace Vtinnovations\ContaoSecuritySuite\Headers;

/**
 * One row of the header audit table: a known security header, how it is
 * classified, what the Security Suite / Contao is configured to send, and what
 * was actually observed on the live response.
 */
final readonly class HeaderRow
{
    /** Configured and observed, values match. */
    public const OK = 'ok';

    /** Recommended, configured, but not seen on the live response. */
    public const NOT_OBSERVED = 'not_observed';

    /** Recommended and neither configured nor observed. */
    public const MISSING = 'missing';

    /** Observed but not configured by the Suite — comes from elsewhere. */
    public const EXTERNAL = 'external';

    /** Deliberately not managed (contextual / legacy header left alone). */
    public const INACTIVE = 'inactive';

    public function __construct(
        public string $name,
        public string $classification,
        public ?string $configuredValue,
        public ?string $observedValue,
        public int $observedCount,
        public string $status,
        public bool $liveAuditAvailable,
    ) {
    }
}
