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

namespace Vtinnovations\ContaoSecuritySuite\LoginIntelligence;

/**
 * The centralised, deterministic thresholds the login-intelligence rules use.
 * No thresholds live in templates or scattered through the analyzer body — they
 * are all here, fed from container parameters (contao_security_suite.login.*)
 * so a later Settings screen can make them configurable without touching a rule.
 *
 * Every rule is a plain count/window comparison over the persisted failed-login
 * aggregates. None of them assert compromise.
 */
final class DetectionThresholds
{
    public function __construct(
        /** Analysis window for all login-intelligence rules, in days. */
        public readonly int $windowDays = 3,
        /** Failed attempts against one username before the cluster is surfaced. */
        public readonly int $minAttemptsPerUsername = 10,
        /** Failed attempts from one source IP before the cluster is surfaced. */
        public readonly int $minAttemptsPerIp = 15,
        /** Distinct source IPs against one username that make it "distributed" (possible credential stuffing). */
        public readonly int $distributedIpThreshold = 3,
        /** Distinct usernames from one IP that look like password spraying. */
        public readonly int $minUsernamesForSpraying = 5,
        /** Failed attempts immediately before a successful login that warrant heightened attention. */
        public readonly int $successAfterFailuresThreshold = 10,
        /** Window before a successful login in which preceding failures are counted, in hours. */
        public readonly int $successCorrelationHours = 24,
    ) {
    }

    public function windowStart(\DateTimeImmutable $now): \DateTimeImmutable
    {
        return $now->modify('-'.max(1, $this->windowDays).' days');
    }
}
