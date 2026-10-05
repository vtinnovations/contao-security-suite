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

namespace Vtinnovations\ContaoSecuritySuite\Remediation\Guidance;

use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRecord;
use Vtinnovations\ContaoSecuritySuite\Remediation\GuidanceSource;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationGuidance;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationText;

final class TlsGuidance implements GuidanceSource
{
    public function __construct(private readonly RemediationText $text = new RemediationText()) {}
    public function supports(string $checkKey): bool { return 'ssl_tls.certificate_health' === $checkKey; }
    public function guide(FindingRecord $finding): RemediationGuidance
    {
        return new RemediationGuidance([$this->text->t('guide.tlsCertificate')], '/contao?do=security_suite_headers', 'viewInstructions', $this->text->t('guide.reason.tlsExternal'));
    }
}
