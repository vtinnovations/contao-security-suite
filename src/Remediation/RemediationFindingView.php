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
 * The remediation section of a finding detail view (#24): the class, the action
 * label, the preview, whether it can currently run, and whether a previous fix
 * can be rolled back.
 */
final readonly class RemediationFindingView
{
    /**
     * @param list<array<string, mixed>> $history rows from tl_secsuite_remediation
     */
    public function __construct(
        public FindingRecord $finding,
        public RemediationClass $class,
        public ?string $handlerKey,
        public ?string $actionLabelKey,
        public RemediationPreview $preview,
        public bool $eligible,
        public ?string $ineligibleReason,
        public bool $rollbackAvailable,
        public array $history = [],
    ) {
    }

    public function showFixButton(): bool
    {
        return $this->class->isAutomatic() && $this->eligible && $this->finding->isOpen();
    }
}
