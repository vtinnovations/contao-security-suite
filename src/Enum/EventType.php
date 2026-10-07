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

    // ---- Active Protection (backend-login protection) --------------------
    case SourceRateLimited = 'source_rate_limited';
    case SourceAutoBlocked = 'source_auto_blocked';
    case SourceManualBlocked = 'source_manual_blocked';
    case SourceUnblocked = 'source_unblocked';
    case SourceTrusted = 'source_trusted';
    case SourceUntrusted = 'source_untrusted';
    case PasswordSprayBlocked = 'password_spray_blocked';
    case AttackModeEnabled = 'attack_mode_enabled';
    case AttackModeDisabled = 'attack_mode_disabled';
    case ProtectedLoginRejected = 'protected_login_rejected';
    case MaliciousPathProbe = 'malicious_path_probe';
    case ProbeAttackDetected = 'probe_attack_detected';
    case SourceReputationEscalated = 'source_reputation_escalated';
    case FrontendRateLimited = 'frontend_rate_limited';
    case PasswordResetRateLimited = 'password_reset_rate_limited';
    case DangerousUploadBlocked = 'dangerous_upload_blocked';
    case NotificationSent = 'notification_sent';
    case NotificationSuppressed = 'notification_suppressed';
    case RepeatOffenderDetected = 'repeat_offender_detected';
    case ChallengeRequired = 'challenge_required';
    case ChallengePassed = 'challenge_passed';
    case ChallengeFailed = 'challenge_failed';
    case SessionStarted = 'session_started';
    case SessionAnomalyDetected = 'session_anomaly_detected';
    case SessionTerminated = 'session_terminated';
    case BackendLockdownEnabled = 'backend_lockdown_enabled';
    case BackendLockdownDisabled = 'backend_lockdown_disabled';
    case BackendLockdownRejectedRequest = 'backend_lockdown_rejected_request';
    case ExternalBlockQueued = 'external_block_queued';
    case ExternalBlockConfirmed = 'external_block_confirmed';
    case ExternalBlockFailed = 'external_block_failed';
    case ThreatIntelligenceEnriched = 'threat_intelligence_enriched';
    case ThreatIntelligenceFailed = 'threat_intelligence_failed';
    case SensitivePathDenied = 'sensitive_path_denied';
    case EvidenceExported = 'evidence_exported';
    case DistributedAccountAttack = 'distributed_account_attack';
    case DistributedPasswordSpray = 'password_spray_detected';
    case DistributedRouteAttack = 'distributed_route_attack';
    case SiteAttackVelocityHigh = 'site_attack_velocity_high';
    case DistributedAttackEscalated = 'distributed_attack_escalated';
    case SuccessfulLoginDuringAttack = 'successful_login_during_attack';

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
            self::SourceAutoBlocked, self::SourceManualBlocked, self::PasswordSprayBlocked,
            self::ProtectedLoginRejected, self::AttackModeEnabled, self::DistributedAccountAttack,
            self::DistributedPasswordSpray, self::DistributedRouteAttack, self::SiteAttackVelocityHigh,
            self::DistributedAttackEscalated, self::SuccessfulLoginDuringAttack => 'discipline-protect',
            self::SourceRateLimited => 'event-login-failed',
            self::MaliciousPathProbe, self::ProbeAttackDetected, self::DangerousUploadBlocked => 'discipline-protect',
            self::FrontendRateLimited, self::PasswordResetRateLimited => 'event-suspicious',
            self::NotificationSent, self::NotificationSuppressed => 'module-settings',
            self::SourceReputationEscalated, self::RepeatOffenderDetected => 'discipline-protect',
            self::ChallengeRequired, self::ChallengePassed, self::ChallengeFailed, self::SessionStarted, self::SessionAnomalyDetected, self::SessionTerminated, self::BackendLockdownEnabled, self::BackendLockdownDisabled, self::BackendLockdownRejectedRequest, self::ExternalBlockQueued, self::ExternalBlockConfirmed, self::ExternalBlockFailed, self::ThreatIntelligenceEnriched, self::ThreatIntelligenceFailed, self::SensitivePathDenied, self::EvidenceExported => 'discipline-protect',
            self::SourceUnblocked, self::SourceTrusted, self::SourceUntrusted, self::AttackModeDisabled => 'severity-info',
            self::FindingOpened, self::FindingReopened, self::FindingIgnored, self::FindingRiskAccepted, self::FindingRiskExpired, self::AdvisoryPublished => 'module-issues',
        };
    }

    public function discipline(): SecurityDiscipline
    {
        return match ($this) {
            self::RequestBlocked, self::RemediationApplied, self::RemediationFailed,
            self::RemediationRolledBack, self::BulkRemediationCompleted,
            self::SourceRateLimited, self::SourceAutoBlocked, self::SourceManualBlocked,
            self::SourceUnblocked, self::SourceTrusted, self::SourceUntrusted, self::PasswordSprayBlocked,
            self::AttackModeEnabled, self::AttackModeDisabled, self::ProtectedLoginRejected,
            self::MaliciousPathProbe, self::ProbeAttackDetected, self::SourceReputationEscalated,
            self::FrontendRateLimited, self::PasswordResetRateLimited, self::DangerousUploadBlocked,
            self::NotificationSent, self::NotificationSuppressed, self::RepeatOffenderDetected,
            self::ChallengeRequired, self::ChallengePassed, self::ChallengeFailed, self::SessionStarted, self::SessionAnomalyDetected, self::SessionTerminated, self::BackendLockdownEnabled, self::BackendLockdownDisabled, self::BackendLockdownRejectedRequest, self::ExternalBlockQueued, self::ExternalBlockConfirmed, self::ExternalBlockFailed, self::ThreatIntelligenceEnriched, self::ThreatIntelligenceFailed, self::SensitivePathDenied, self::EvidenceExported => SecurityDiscipline::Protect,
            self::DistributedAccountAttack, self::DistributedPasswordSpray, self::DistributedRouteAttack,
            self::SiteAttackVelocityHigh, self::DistributedAttackEscalated, self::SuccessfulLoginDuringAttack => SecurityDiscipline::Protect,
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
            self::SourceRateLimited, self::SourceAutoBlocked, self::SourceManualBlocked,
            self::SourceUnblocked, self::SourceTrusted, self::SourceUntrusted, self::PasswordSprayBlocked,
            self::AttackModeEnabled, self::AttackModeDisabled, self::ProtectedLoginRejected => 'protection',
            self::MaliciousPathProbe, self::ProbeAttackDetected, self::SourceReputationEscalated,
            self::FrontendRateLimited, self::PasswordResetRateLimited, self::DangerousUploadBlocked,
            self::NotificationSent, self::NotificationSuppressed, self::RepeatOffenderDetected,
            self::ChallengeRequired, self::ChallengePassed, self::ChallengeFailed, self::SessionStarted, self::SessionAnomalyDetected, self::SessionTerminated, self::BackendLockdownEnabled, self::BackendLockdownDisabled, self::BackendLockdownRejectedRequest, self::ExternalBlockQueued, self::ExternalBlockConfirmed, self::ExternalBlockFailed, self::ThreatIntelligenceEnriched, self::ThreatIntelligenceFailed, self::SensitivePathDenied, self::EvidenceExported => 'protection',
            self::DistributedAccountAttack, self::DistributedPasswordSpray, self::DistributedRouteAttack,
            self::SiteAttackVelocityHigh, self::DistributedAttackEscalated, self::SuccessfulLoginDuringAttack => 'protection',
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
        return ['authentication', 'scan', 'finding', 'csp', 'configuration', 'file', 'extension', 'report', 'system', 'remediation', 'protection'];
    }
}
