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
 * Optional contract for a handler whose fix cannot be proven by simply re-running
 * the check in the same request (file-based PHP / environment configuration,
 * Composer). The coordinator uses this instead of {@see RemediationVerifier}.
 * It must still never report "verified" on the strength of a write alone.
 */
interface VerifiesRemediation
{
    public function verify(FindingRecord $finding): RemediationVerification;
}
