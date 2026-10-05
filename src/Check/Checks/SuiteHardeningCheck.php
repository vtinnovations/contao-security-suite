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

namespace Vtinnovations\ContaoSecuritySuite\Check\Checks;

use Vtinnovations\ContaoSecuritySuite\Check\CheckCategory;
use Vtinnovations\ContaoSecuritySuite\Check\CheckResult;
use Vtinnovations\ContaoSecuritySuite\Check\SecurityCheck;
use Vtinnovations\ContaoSecuritySuite\Enum\RemediationType;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Settings\SecuritySuiteSettings;
use Vtinnovations\ContaoSecuritySuite\Settings\SettingSchema;

/**
 * The Security Suite's own hardening: the monitoring and audit features the Suite relies on must
 * be on, and security-event retention must be long enough to investigate an incident after the
 * fact (shorter than {@see self::MIN_RETENTION_DAYS} days and the evidence trail of a slow-burn
 * attack is gone before anyone looks).
 *
 * Everything this check flags is a Security-Suite-owned setting, so the whole finding has an
 * {@see \Vtinnovations\ContaoSecuritySuite\Enum\RemediationClass::AutoSafe} fix: raising or
 * re-enabling a Suite setting has no effect on the website and is fully reversible. A feature the
 * administrator switched off is *not* the same as "nothing found" — the audit checks that depend
 * on it report "disabled", and this check says so.
 *
 * Active Protection is intentionally not part of this baseline: whether to reject login sources is
 * a deliberate operating decision, not a misconfiguration.
 */
final class SuiteHardeningCheck implements SecurityCheck
{
    public const MIN_RETENTION_DAYS = 30;

    /**
     * Boolean Suite settings that must be on for the audit to mean anything.
     *
     * @var list<string>
     */
    public const REQUIRED_ON = [
        SettingSchema::MONITORING_ENABLED,
        SettingSchema::RECORD_LOGIN_EVENTS,
        SettingSchema::FILE_SCAN_ENABLED,
        SettingSchema::FILE_INTEGRITY_ENABLED,
        SettingSchema::ADVISORY_CHECKS_ENABLED,
    ];

    private const WEIGHT = 5;

    public function __construct(private readonly SecuritySuiteSettings $settings)
    {
    }

    public function key(): string
    {
        return 'suite.hardening';
    }

    public function category(): string
    {
        return CheckCategory::MONITORING;
    }

    /**
     * The settings that deviate from the recommended baseline, as setting key => recommended value.
     * The single source for both the finding and its remediation handler.
     *
     * @return array<string, int|bool>
     */
    public function deviations(): array
    {
        $out = [];

        if ((int) $this->settings->get(SettingSchema::EVENT_RETENTION_DAYS) < self::MIN_RETENTION_DAYS) {
            $out[SettingSchema::EVENT_RETENTION_DAYS] = self::MIN_RETENTION_DAYS;
        }

        foreach (self::REQUIRED_ON as $key) {
            if (!(bool) $this->settings->get($key)) {
                $out[$key] = true;
            }
        }

        return $out;
    }

    public function run(): CheckResult
    {
        $deviations = $this->deviations();
        $retention = (int) $this->settings->get(SettingSchema::EVENT_RETENTION_DAYS);

        if ([] === $deviations) {
            return CheckResult::passed(
                $this->key(),
                CheckCategory::MONITORING,
                self::WEIGHT,
                'Security Suite configuration is sound',
                \sprintf('Security events are retained for %d days, which is enough to investigate a delayed-discovery incident, and every monitoring and audit feature is switched on.', $retention),
            );
        }

        $evidence = [];

        foreach ($deviations as $key => $recommended) {
            $evidence[] = SettingSchema::EVENT_RETENTION_DAYS === $key
                ? \sprintf('%s = %d (recommended: at least %d)', $key, $retention, self::MIN_RETENTION_DAYS)
                : \sprintf('%s = off (recommended: on)', $key);
        }

        $retentionOnly = [SettingSchema::EVENT_RETENTION_DAYS] === array_keys($deviations);

        return CheckResult::warning(
            $this->key(),
            CheckCategory::MONITORING,
            self::WEIGHT,
            Severity::Low,
            $retentionOnly ? 'Security event retention is short' : 'Security Suite monitoring is not fully enabled',
            $retentionOnly
                ? \sprintf('Security events are retained for only %d days. An attack discovered weeks later would have no evidence trail. The Security Suite can raise this to %d days automatically.', $retention, self::MIN_RETENTION_DAYS)
                : \sprintf('%d Security Suite setting(s) deviate from the recommended baseline, so parts of the audit are silent or the evidence trail is short. The Security Suite can restore the recommended values automatically.', \count($deviations)),
            $evidence,
            'Security Suite settings',
            RemediationType::Automatic,
        );
    }
}
