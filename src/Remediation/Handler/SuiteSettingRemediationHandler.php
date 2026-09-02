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

namespace Vtinnovations\ContaoSecuritySuite\Remediation\Handler;

use Vtinnovations\ContaoSecuritySuite\Check\Checks\SuiteHardeningCheck;
use Vtinnovations\ContaoSecuritySuite\Enum\RemediationClass;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRecord;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationApplication;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationEligibility;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationHandler;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationPreview;
use Vtinnovations\ContaoSecuritySuite\Settings\SecuritySuiteSettings;
use Vtinnovations\ContaoSecuritySuite\Settings\SettingSchema;

/**
 * AUTO_SAFE: raise the Security Suite's own security-event retention window to
 * the recommended minimum. This changes one Suite-owned numeric setting, has no
 * compatibility impact whatsoever and is fully reversible.
 */
final class SuiteSettingRemediationHandler implements RemediationHandler
{
    public function __construct(private readonly SecuritySuiteSettings $settings)
    {
    }

    public function key(): string
    {
        return 'suite.event_retention';
    }

    public function class(): RemediationClass
    {
        return RemediationClass::AutoSafe;
    }

    public function supports(FindingRecord $finding): bool
    {
        return 'suite.hardening' === $finding->checkKey;
    }

    public function labelKey(): string
    {
        return 'fixAutomatically';
    }

    public function preview(FindingRecord $finding): RemediationPreview
    {
        $current = $this->current();

        return new RemediationPreview(
            class: RemediationClass::AutoSafe,
            currentState: \sprintf('Security events are retained for %d days.', $current),
            proposedState: \sprintf('Security events will be retained for %d days.', SuiteHardeningCheck::MIN_RETENTION_DAYS),
            whyItHelps: 'A longer retention window keeps the evidence trail available long enough to investigate an incident that is discovered weeks after it started.',
            compatibilityImpact: 'None. This only affects how long the Security Suite keeps its own event log; no site behaviour changes.',
            rollbackAvailable: true,
            changes: [\sprintf('event_retention_days: %d → %d', $current, SuiteHardeningCheck::MIN_RETENTION_DAYS)],
        );
    }

    public function canRun(FindingRecord $finding): RemediationEligibility
    {
        if ($this->current() >= SuiteHardeningCheck::MIN_RETENTION_DAYS) {
            return RemediationEligibility::no('The retention window already meets the recommended minimum.');
        }

        return RemediationEligibility::yes();
    }

    public function apply(FindingRecord $finding, string $actor): RemediationApplication
    {
        $current = $this->current();

        if ($current >= SuiteHardeningCheck::MIN_RETENTION_DAYS) {
            return RemediationApplication::noop('Retention already meets the recommended minimum.');
        }

        $result = $this->settings->update(
            [SettingSchema::EVENT_RETENTION_DAYS => (string) SuiteHardeningCheck::MIN_RETENTION_DAYS],
            $actor,
        );

        if ([] !== $result->errors) {
            throw new \RuntimeException('The retention setting was rejected: '.implode('; ', $result->errors));
        }

        return new RemediationApplication(
            summary: \sprintf('Raised security-event retention from %d to %d days.', $current, SuiteHardeningCheck::MIN_RETENTION_DAYS),
            changes: [\sprintf('event_retention_days: %d → %d', $current, SuiteHardeningCheck::MIN_RETENTION_DAYS)],
            rollbackAvailable: true,
            snapshot: ['event_retention_days' => $current],
        );
    }

    public function rollback(FindingRecord $finding, array $snapshot, string $actor): void
    {
        $previous = (int) ($snapshot['event_retention_days'] ?? 0);

        if ($previous <= 0) {
            throw new \RuntimeException('No previous retention value was recorded.');
        }

        $this->settings->update([SettingSchema::EVENT_RETENTION_DAYS => (string) $previous], $actor);
    }

    private function current(): int
    {
        return (int) $this->settings->get(SettingSchema::EVENT_RETENTION_DAYS);
    }
}
