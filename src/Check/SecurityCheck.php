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

namespace Vtinnovations\ContaoSecuritySuite\Check;

/**
 * One independent security check. Implementations are auto-registered (tagged
 * `contao_security_suite.check`) and collected by {@see CheckRegistry}; the scan
 * runner runs each in isolation so one failing check cannot stop the rest.
 *
 * A check evaluates local Contao / application state only — no external
 * services — and returns a single {@see CheckResult}. Throwing is allowed: the
 * runner records it as "check could not run", which is never scored as secure
 * or insecure.
 */
interface SecurityCheck
{
    /**
     * A stable, unique, dotted identifier, e.g. "contao.app_debug".
     * It is the finding key and must never change once shipped.
     */
    public function key(): string;

    /**
     * The security domain this check contributes to (a {@see CheckCategory}
     * constant). Declared here so the registry and dashboard know which domains
     * are covered without having to run every check.
     */
    public function category(): string;

    public function run(): CheckResult;
}
