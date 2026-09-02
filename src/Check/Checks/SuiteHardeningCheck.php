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
 * The Security Suite's own hardening: security-event retention should be long
 * enough to investigate an incident after the fact. A retention window shorter
 * than {@see self::MIN_RETENTION_DAYS} days means the evidence trail for a
 * slow-burn attack is gone before anyone looks.
 *
 * This is the one check with an {@see \Vtinnovations\ContaoSecuritySuite\Enum\RemediationClass::AutoSafe}
 * fix: raising a Suite-owned numeric setting has no compatibility impact and is
 * fully reversible.
 */
final class SuiteHardeningCheck implements SecurityCheck
{
    public const MIN_RETENTION_DAYS = 30;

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

    public function run(): CheckResult
    {
        $retention = (int) $this->settings->get(SettingSchema::EVENT_RETENTION_DAYS);

        if ($retention >= self::MIN_RETENTION_DAYS) {
            return CheckResult::passed(
                $this->key(),
                CheckCategory::MONITORING,
                self::WEIGHT,
                'Security Suite retention is adequate',
                \sprintf('Security events are retained for %d days, which is enough to investigate a delayed-discovery incident.', $retention),
            );
        }

        return CheckResult::warning(
            $this->key(),
            CheckCategory::MONITORING,
            self::WEIGHT,
            Severity::Low,
            'Security event retention is short',
            \sprintf('Security events are retained for only %d days. An attack discovered weeks later would have no evidence trail. The Security Suite can raise this to %d days automatically.', $retention, self::MIN_RETENTION_DAYS),
            [\sprintf('event_retention_days = %d (recommended: at least %d)', $retention, self::MIN_RETENTION_DAYS)],
            'Security Suite settings',
            RemediationType::Automatic,
        );
    }
}
