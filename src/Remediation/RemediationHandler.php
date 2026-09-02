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

namespace Vtinnovations\ContaoSecuritySuite\Remediation;

use Vtinnovations\ContaoSecuritySuite\Enum\RemediationClass;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRecord;

/**
 * One remediation capability. Implementations are auto-registered (tagged
 * `contao_security_suite.remediation_handler`) and collected by
 * {@see RemediationRegistry}. A handler owns exactly the fix for the check
 * key(s) it {@see self::supports()}.
 *
 * The coordinator never calls {@see self::apply()} for a non-automatic class.
 * {@see self::apply()} MUST be idempotent — running it twice must not duplicate
 * headers, directives or configuration.
 */
interface RemediationHandler
{
    /** A stable, unique identifier for this handler (persisted with the history). */
    public function key(): string;

    public function class(): RemediationClass;

    public function supports(FindingRecord $finding): bool;

    /** Translation key under MSC.securitySuite.remediation.label for the action button. */
    public function labelKey(): string;

    public function preview(FindingRecord $finding): RemediationPreview;

    /**
     * Precondition check run immediately before {@see self::apply()}. Returns
     * "not eligible" with a reason when the specific finding cannot be fixed
     * even though this handler supports the check key (e.g. the CSP finding also
     * has a wildcard source that must be tightened by hand).
     */
    public function canRun(FindingRecord $finding): RemediationEligibility;

    /**
     * Apply the fix. Throws on failure — the coordinator catches it, keeps the
     * finding open and records the failure. Must be idempotent. The returned
     * {@see RemediationApplication} carries the rollback snapshot the coordinator
     * persists.
     */
    public function apply(FindingRecord $finding, string $actor): RemediationApplication;

    /**
     * Undo the last applied fix from the recorded snapshot. Throws when rollback
     * is not available.
     *
     * @param array<string, mixed> $snapshot the payload recorded at apply time
     */
    public function rollback(FindingRecord $finding, array $snapshot, string $actor): void;
}
