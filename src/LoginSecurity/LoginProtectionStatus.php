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

namespace Vtinnovations\ContaoSecuritySuite\LoginSecurity;

/**
 * A factual statement of what login protection is (and is not) in force.
 *
 * This stage is MONITOR + AUDIT only: the Security Suite blocks nothing. IP
 * blocking is "Not configured" and its action is deferred, never a button that
 * does nothing. Contao's own backend login behaviour is reported as-is.
 */
final readonly class LoginProtectionStatus
{
    public function __construct(
        /** Whether the Security Suite is actively blocking/enforcing anything (always false this stage). */
        public bool $suiteEnforcing,
        /** Contao core does not lock backend accounts or throttle by IP on failed logins by default. */
        public string $contaoThrottlingKey,
        /** 'not_configured' — active blocking belongs to a later dedicated stage. */
        public string $ipBlockingKey,
        /** Whether Contao enforces 2FA for every backend user. */
        public bool $twoFactorEnforced,
    ) {
    }
}
