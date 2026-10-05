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
 * One open finding in a remediation plan (#9): its record, its remediation
 * class, whether the Suite can currently run it, and the shortest path when it
 * cannot.
 */
final readonly class RemediationPlanItem
{
    public function __construct(
        public FindingRecord $finding,
        public RemediationClass $class,
        public bool $eligible,
        public ?string $ineligibleReason,
        public string $whatWillChange,
        public ?string $assistUrl = null,
        public ?string $assistLabelKey = null,
        public ?string $instructionKey = null,
        /** @var list<string> concrete steps from the guidance source (assisted / manual / not currently runnable) */
        public array $instructions = [],
        public ?string $manualReason = null,
    ) {
    }

    /** Included in the default "fix everything safe" execution. */
    public function autoSelected(): bool
    {
        return $this->eligible && RemediationClass::AutoSafe === $this->class;
    }

    /** Automatic, but only after the administrator explicitly ticks it. */
    public function needsConfirmation(): bool
    {
        return $this->eligible && RemediationClass::AutoConfirm === $this->class;
    }

    public function isManual(): bool
    {
        return !$this->class->isAutomatic() || !$this->eligible;
    }
}
