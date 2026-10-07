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

/**
 * What the CURRENT backend request looks like to Active Protection, for the administrator only.
 *
 * Header values are never carried — only whether each forwarding header is present — because the
 * purpose is to show which address enforcement uses and why, not to republish client-controlled
 * input. `enforcementIp` is the exact value handed to the standing-block lookup.
 */
final readonly class ClientIpDiagnostic
{
    public function __construct(
        public ?string $remoteAddr,
        public ?string $clientIp,
        /** @var list<string> */
        public array $clientIps,
        public ?string $enforcementIp,
        public bool $viaTrustedProxy,
        public ?string $peer,
        public bool $hasForwardedFor,
        public bool $hasCloudflare,
        public bool $hasForwarded,
        public bool $hasRealIp,
        /** True when blocks are enforced at all (valid Pro licence). */
        public bool $enforcing,
        public bool $matchesExactManual,
        public bool $matchesManualNetwork,
        public bool $matchesAutomatic,
        public bool $trusted,
        public bool $deny,
        public ?int $blockId,
        public ?string $blockSource,
        /** The resolved address is private/loopback/reserved, or forwarding headers are ignored. */
        public bool $proxyUnreliable,
        /** 'ipv4' | 'ipv6' | null */
        public ?string $family,
        /** unlicensed | free | pro */
        public string $licenceState = 'unlicensed',
        /** Safe category code when enforcement is disabled. */
        public ?string $enforcementReason = null,
    ) {
    }

    public function hasAnyForwardingHeader(): bool
    {
        return $this->hasForwardedFor || $this->hasCloudflare || $this->hasForwarded || $this->hasRealIp;
    }
}
