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
 * A factual statement of Contao's own backend-login behaviour and 2FA
 * enforcement, used by the Login Security account section.
 *
 * The Security Suite's Active Protection status (enforcing / Attack Mode / block
 * list) is a separate view model, {@see \Vtinnovations\ContaoSecuritySuite\Protection\ProtectionView}.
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
