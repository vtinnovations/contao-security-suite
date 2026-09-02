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

/**
 * Whether Contao's HSTS response header is enabled.
 *
 * Contao removes the transport-security response listener from the container
 * when contao.security.hsts.enabled is false, so the presence of that service
 * (injected here as a nullable reference) is the authoritative signal.
 */
final class HstsState
{
    public function __construct(private readonly ?object $transportSecurityListener)
    {
    }

    public function isEnabled(): bool
    {
        return null !== $this->transportSecurityListener;
    }
}
