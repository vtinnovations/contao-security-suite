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

namespace Vtinnovations\ContaoSecuritySuite\Enum;

/**
 * Category of a recorded security event. The list mirrors the activity sources
 * the timeline is expected to combine in later stages.
 */
enum EventType: string
{
    case LoginFailed = 'login_failed';
    case LoginSucceeded = 'login_succeeded';
    case BruteForceSuspected = 'brute_force_suspected';
    case CspViolation = 'csp_violation';
    case SuspiciousRequest = 'suspicious_request';
    case RequestBlocked = 'request_blocked';
    case FileIntegrity = 'file_integrity';
    case ConfigurationChange = 'configuration_change';
    case UserChange = 'user_change';
    case ExtensionUpdate = 'extension_update';
    case CoreUpdate = 'core_update';
    case ScanStarted = 'scan_started';
    case ScanCompleted = 'scan_completed';
    case ScanFailed = 'scan_failed';
    case FindingOpened = 'finding_opened';
    case FindingResolved = 'finding_resolved';
    case FindingReopened = 'finding_reopened';
    case FindingIgnored = 'finding_ignored';
    case FindingRiskAccepted = 'finding_risk_accepted';
    case FindingRiskExpired = 'finding_risk_expired';
    case CspEnabled = 'csp_enabled';
    case CspChanged = 'csp_changed';
    case CspDisabled = 'csp_disabled';
    case CspRestored = 'csp_restored';
    case AdvisoryPublished = 'advisory_published';
    case HeaderConfigApplied = 'header_config_applied';
    case HeaderConfigDisabled = 'header_config_disabled';
    case FileBaselineEstablished = 'file_baseline_established';
    case FileBaselineUpdated = 'file_baseline_updated';
    case DependencyAuditCompleted = 'dependency_audit_completed';
    case VulnerablePackageDetected = 'vulnerable_package_detected';
    case SettingsChanged = 'settings_changed';
    case ReportExported = 'report_exported';
    case SystemConditionDetected = 'system_condition_detected';
    case RemediationApplied = 'remediation_applied';
    case RemediationFailed = 'remediation_failed';
    case RemediationRolledBack = 'remediation_rolled_back';
    case BulkRemediationCompleted = 'bulk_remediation_completed';

    public function icon(): string
    {
        return match ($this) {
            self::LoginFailed, self::BruteForceSuspected => 'event-login-failed',
            self::LoginSucceeded => 'event-login-ok',
            self::CspViolation, self::CspEnabled, self::CspChanged, self::CspDisabled, self::CspRestored => 'module-csp',
            self::SuspiciousRequest => 'event-suspicious',
            self::RequestBlocked => 'discipline-protect',
            self::FileIntegrity, self::FileBaselineEstablished, self::FileBaselineUpdated => 'module-files',
            self::ConfigurationChange, self::HeaderConfigApplied, self::HeaderConfigDisabled => 'module-settings',
            self::UserChange => 'module-users',
            self::ExtensionUpdate, self::DependencyAuditCompleted => 'module-extensions',
            self::VulnerablePackageDetected => 'module-issues',
            self::CoreUpdate, self::SystemConditionDetected => 'module-system',
            self::SettingsChanged => 'module-settings',
            self::ReportExported => 'module-reports',
            self::ScanStarted, self::ScanCompleted, self::ScanFailed => 'action-scan',
            self::FindingResolved, self::RemediationApplied => 'severity-success',
            self::RemediationFailed => 'severity-high',
            self::RemediationRolledBack, self::BulkRemediationCompleted => 'discipline-protect',
            self::FindingOpened, self::FindingReopened, self::FindingIgnored, self::FindingRiskAccepted, self::FindingRiskExpired, self::AdvisoryPublished => 'module-issues',
        };
    }

    public function discipline(): SecurityDiscipline
    {
        return match ($this) {
            self::RequestBlocked, self::RemediationApplied, self::RemediationFailed,
            self::RemediationRolledBack, self::BulkRemediationCompleted => SecurityDiscipline::Protect,
            self::ScanStarted, self::ScanCompleted, self::ScanFailed,
            self::FindingOpened, self::FindingResolved, self::FindingReopened,
            self::FindingIgnored, self::FindingRiskAccepted, self::FindingRiskExpired,
            self::CspEnabled, self::CspChanged, self::CspDisabled, self::CspRestored,
            self::AdvisoryPublished, self::HeaderConfigApplied, self::HeaderConfigDisabled,
            self::FileBaselineEstablished, self::FileBaselineUpdated, self::DependencyAuditCompleted,
            self::VulnerablePackageDetected, self::SettingsChanged, self::ReportExported,
            self::SystemConditionDetected => SecurityDiscipline::Audit,
            default => SecurityDiscipline::Monitor,
        };
    }

    /**
     * The security-event "family" a type belongs to — the coarse filter the
     * Events screen exposes (all real families a filter can select).
     */
    public function family(): string
    {
        return match ($this) {
            self::LoginFailed, self::LoginSucceeded, self::BruteForceSuspected => 'authentication',
            self::ScanStarted, self::ScanCompleted, self::ScanFailed => 'scan',
            self::FindingOpened, self::FindingResolved, self::FindingReopened,
            self::FindingIgnored, self::FindingRiskAccepted, self::FindingRiskExpired => 'finding',
            self::CspViolation, self::CspEnabled, self::CspChanged, self::CspDisabled, self::CspRestored => 'csp',
            self::SuspiciousRequest, self::RequestBlocked => 'request',
            self::FileIntegrity, self::FileBaselineEstablished, self::FileBaselineUpdated => 'file',
            self::ConfigurationChange, self::HeaderConfigApplied, self::HeaderConfigDisabled,
            self::SettingsChanged => 'configuration',
            self::UserChange => 'account',
            self::ExtensionUpdate, self::CoreUpdate, self::AdvisoryPublished, self::DependencyAuditCompleted, self::VulnerablePackageDetected => 'extension',
            self::ReportExported => 'report',
            self::SystemConditionDetected => 'system',
            self::RemediationApplied, self::RemediationFailed, self::RemediationRolledBack,
            self::BulkRemediationCompleted => 'remediation',
        };
    }

    /**
     * Families that correspond to at least one event type actually recorded by
     * the currently implemented modules.
     *
     * @return list<string>
     */
    public static function implementedFamilies(): array
    {
        return ['authentication', 'scan', 'finding', 'csp', 'configuration', 'file', 'extension', 'report', 'system', 'remediation'];
    }
}
