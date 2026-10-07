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

/** The canonical source used by Active Protection and its admin diagnostic. */
final readonly class ClientIpResolution
{
    public const DIRECT = 'direct';
    public const TRUSTED_PROXY = 'trusted_proxy';

    public function __construct(
        public ?string $ip,
        public string $method,
    ) {
    }

    public function isTrustedProxy(): bool
    {
        return self::TRUSTED_PROXY === $this->method;
    }
}
