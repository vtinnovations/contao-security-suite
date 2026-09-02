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

/**
 * A configurable remediation handler for coordinator / architecture tests.
 */
final class FakeRemediationHandler implements RemediationHandler
{
    public int $applyCalls = 0;
    public int $rollbackCalls = 0;

    /** @var callable|null a hook run inside apply() — used to model verification flipping */
    public $onApply = null;

    public function __construct(
        private readonly string $key,
        private readonly string $supportsCheckKey,
        private readonly RemediationClass $class = RemediationClass::AutoSafe,
        public bool $eligible = true,
        public ?string $ineligibleReason = null,
        public bool $throwOnApply = false,
        public bool $rollbackAvailable = true,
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
        return 'fixAutomatically';
    }

    public function preview(FindingRecord $finding): RemediationPreview
    {
        return new RemediationPreview(
            class: $this->class,
            currentState: 'bad',
            proposedState: 'good',
            whyItHelps: 'because',
            compatibilityImpact: 'none',
            rollbackAvailable: $this->rollbackAvailable,
            changes: ['did a thing'],
        );
    }

    public function canRun(FindingRecord $finding): RemediationEligibility
    {
        return $this->eligible
            ? RemediationEligibility::yes()
            : RemediationEligibility::no($this->ineligibleReason ?? 'not eligible');
    }

    public function apply(FindingRecord $finding, string $actor): RemediationApplication
    {
        ++$this->applyCalls;

        if ($this->throwOnApply) {
            throw new \RuntimeException('apply failed for '.$this->key);
        }

        if (null !== $this->onApply) {
            ($this->onApply)();
        }

        return new RemediationApplication(
            summary: 'fixed '.$finding->checkKey,
            changes: ['changed X'],
            rollbackAvailable: $this->rollbackAvailable,
            snapshot: $this->rollbackAvailable ? ['prev' => 'value'] : [],
        );
    }

    public function rollback(FindingRecord $finding, array $snapshot, string $actor): void
    {
        ++$this->rollbackCalls;

        if (!$this->rollbackAvailable) {
            throw new \RuntimeException('rollback not available');
        }
    }
}
