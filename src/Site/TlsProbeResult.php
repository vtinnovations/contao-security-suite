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

namespace Vtinnovations\ContaoSecuritySuite\Site;

final readonly class TlsProbeResult
{
    public function __construct(
        public string $host,
        public bool $available,
        public ?int $expiresAt = null,
        public bool $hostnameMatches = false,
        public ?string $error = null,
    ) {
    }
}
