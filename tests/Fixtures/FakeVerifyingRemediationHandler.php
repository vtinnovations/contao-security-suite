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

namespace Vtinnovations\ContaoSecuritySuite\Tests\Fixtures;

use Vtinnovations\ContaoSecuritySuite\Enum\RemediationClass;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRecord;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationApplication;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationEligibility;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationHandler;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationPreview;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationVerification;
use Vtinnovations\ContaoSecuritySuite\Remediation\VerifiesRemediation;

/**
 * A handler that brings its own verification (the VerifiesRemediation contract) so a test can
 * model verified / pending / failed without re-running a check.
 */
final class FakeVerifyingRemediationHandler implements RemediationHandler, VerifiesRemediation
{
    public int $applyCalls = 0;

    public function __construct(
        private readonly string $key,
        private readonly string $supportsCheckKey,
        public RemediationVerification $verification,
        private readonly RemediationClass $class = RemediationClass::AutoConfirm,
    ) {
    }

    public function key(): string
    {
        return $this->key;
    }

    public function class(): RemediationClass
    {
        return $this->class;
    }

    public function supports(FindingRecord $finding): bool
    {
        return $finding->checkKey === $this->supportsCheckKey;
    }

    public function labelKey(): string
    {
        return 'applyFix';
    }

    public function preview(FindingRecord $finding): RemediationPreview
    {
        return new RemediationPreview($this->class, 'bad', 'good', 'why', 'compat', true, ['x'], verification: 'proof');
    }

    public function canRun(FindingRecord $finding): RemediationEligibility
    {
        return RemediationEligibility::yes();
    }

    public function apply(FindingRecord $finding, string $actor): RemediationApplication
    {
        ++$this->applyCalls;

        return new RemediationApplication('applied '.$finding->checkKey, ['changed'], true, ['prev' => 1]);
    }

    public function verify(FindingRecord $finding): RemediationVerification
    {
        return $this->verification;
    }

    public function rollback(FindingRecord $finding, array $snapshot, string $actor): void
    {
    }
}
