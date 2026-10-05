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
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationPreview;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationText;
use Vtinnovations\ContaoSecuritySuite\Settings\SecuritySuiteSettings;
use Vtinnovations\ContaoSecuritySuite\Settings\SettingSchema;

/**
 * AUTO_SAFE: restore the Security Suite's own recommended baseline — a retention window of at
 * least {@see SuiteHardeningCheck::MIN_RETENTION_DAYS} days and the monitoring / audit features
 * switched on. Every one of these is a Suite-owned setting written through the central typed
 * {@see SecuritySuiteSettings} service (validated, change-logged, one security event); none
 * changes how the website behaves, and each previous value is the rollback snapshot.
 *
 * It never touches Active Protection, the trusted-source list or any block, and it never turns
 * a check *off* to make a finding disappear.
 */
final class SuiteSettingRemediationHandler extends AbstractRemediationHandler
{
    public function __construct(
        private readonly SecuritySuiteSettings $settings,
        ?RemediationText $text = null,
    ) {
        $this->useText($text);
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
        $deviations = $this->deviations();
        $changes = array_map(fn (string $key, int|bool $recommended): string => $this->describe($key, $recommended), array_keys($deviations), array_values($deviations));

        return new RemediationPreview(
            class: RemediationClass::AutoSafe,
            currentState: $this->t('settings.current', [\count($deviations)]),
            proposedState: $this->t('settings.proposed'),
            whyItHelps: $this->t('settings.why'),
            compatibilityImpact: $this->t('settings.compat'),
            rollbackAvailable: true,
            changes: $changes,
            verification: $this->t('settings.verify'),
        );
    }

    public function canRun(FindingRecord $finding): RemediationEligibility
    {
        return [] === $this->deviations()
            ? RemediationEligibility::no($this->t('settings.nothing'))
            : RemediationEligibility::yes();
    }

    public function apply(FindingRecord $finding, string $actor): RemediationApplication
    {
        $deviations = $this->deviations();

        if ([] === $deviations) {
            return RemediationApplication::noop($this->t('settings.nothing'));
        }

        $snapshot = [];
        $submit = [];

        foreach ($deviations as $key => $recommended) {
            $snapshot[$key] = $this->settings->get($key);
            $submit[$key] = \is_bool($recommended) ? ($recommended ? '1' : '0') : (string) $recommended;
        }

        $result = $this->settings->update($submit, $actor);

        if ([] !== $result->errors) {
            throw new \RuntimeException('A setting was rejected: '.implode('; ', $result->errors));
        }

        return new RemediationApplication(
            $this->t('settings.summary', [\count($deviations)]),
            array_map(fn (string $key, int|bool $recommended): string => $this->describe($key, $recommended), array_keys($deviations), array_values($deviations)),
            true,
            ['previous' => $snapshot],
        );
    }

    public function rollback(FindingRecord $finding, array $snapshot, string $actor): void
    {
        $previous = $snapshot['previous'] ?? null;

        // Backwards compatible with the single-value snapshot of the first release.
        if (!\is_array($previous) && isset($snapshot['event_retention_days'])) {
            $previous = [SettingSchema::EVENT_RETENTION_DAYS => (int) $snapshot['event_retention_days']];
        }

        if (!\is_array($previous) || [] === $previous) {
            throw new \RuntimeException('No previous settings were recorded.');
        }

        $submit = [];

        foreach ($previous as $key => $value) {
            $submit[(string) $key] = \is_bool($value) ? ($value ? '1' : '0') : (string) $value;
        }

        $this->settings->update($submit, $actor);
    }

    /**
     * @return array<string, int|bool>
     */
    private function deviations(): array
    {
        return (new SuiteHardeningCheck($this->settings))->deviations();
    }

    private function describe(string $key, int|bool $recommended): string
    {
        return SettingSchema::EVENT_RETENTION_DAYS === $key
            ? $this->t('settings.changeRetention', [(int) $this->settings->get($key), $recommended])
            : $this->t('settings.changeEnable', [$this->t('settings.label.'.$key)]);
    }
}
