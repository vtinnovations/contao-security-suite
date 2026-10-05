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

use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRecord;

/**
 * Builds {@see RemediationGuidance} for the findings a Security Suite section
 * owns. Auto-registered (tag `contao_security_suite.guidance_source`).
 */
interface GuidanceSource
{
    public function supports(string $checkKey): bool;

    public function guide(FindingRecord $finding): RemediationGuidance;
}
