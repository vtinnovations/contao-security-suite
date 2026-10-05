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

namespace Vtinnovations\ContaoSecuritySuite\Protection;

final readonly class ThreatIntelligenceResult
{
    public function __construct(
        public bool $success,
        public string $provider,
        public ?int $abuseConfidence = null,
        public ?int $asn = null,
        public ?string $organisation = null,
        public ?string $country = null,
        public ?bool $tor = null,
        public string $message = '',
    ) {
    }
}
