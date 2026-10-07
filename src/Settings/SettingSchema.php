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

namespace Vtinnovations\ContaoSecuritySuite\Settings;

/**
 * The single, central declaration of every Security Suite setting: its group,
 * type, coded default and validation bounds. There are no setting keys anywhere
 * else — controllers, templates and services all go through
 * {@see SecuritySuiteSettings}, which is built from this schema.
 *
 * A key is absent from {@see self::definitions()} => it is not a setting.
 */
final class SettingSchema
{
    public const GROUPS = [
        'general', 'monitoring', 'scans', 'retention', 'login', 'active_protection',
        'request_abuse', 'notifications', 'adaptive_challenge', 'incident_response', 'external_enforcement', 'threat_intelligence', 'hardening', 'findings', 'files', 'extensions', 'reports', 'privacy', 'advanced',
    ];

    // ---- keys (referenced by the typed getters) -----------------------------
    public const ENABLED = 'enabled';
    public const DEFAULT_DASHBOARD_RANGE = 'default_dashboard_range';
    public const SHOW_INFORMATIONAL = 'show_informational_findings';

    public const MONITORING_ENABLED = 'monitoring_enabled';
    public const RECORD_LOGIN_EVENTS = 'record_login_events';

    public const SCHEDULED_SCANS_ENABLED = 'scheduled_scans_enabled';
    public const SCAN_FREQUENCY = 'scan_frequency';
    public const SCHEDULED_SCAN_FILE_SCAN = 'scheduled_scan_includes_file_scan';
    public const SCHEDULED_SCAN_ADVISORY = 'scheduled_scan_includes_advisory';
    public const FILE_SCAN_ENABLED = 'file_scan_enabled';

    public const EVENT_RETENTION_DAYS = 'event_retention_days';
    public const SCAN_RETENTION_DAYS = 'scan_history_retention_days';
    public const FINDING_HISTORY_RETENTION_DAYS = 'finding_history_retention_days';

    public const LOGIN_WINDOW_DAYS = 'login_window_days';
    public const LOGIN_MIN_ATTEMPTS_USERNAME = 'login_min_attempts_username';
    public const LOGIN_MIN_ATTEMPTS_IP = 'login_min_attempts_ip';
    public const LOGIN_DISTRIBUTED_IP_THRESHOLD = 'login_distributed_ip_threshold';
    public const LOGIN_MIN_USERNAMES_SPRAYING = 'login_min_usernames_spraying';
    public const LOGIN_SUCCESS_AFTER_FAILURES = 'login_success_after_failures';
    public const LOGIN_SUCCESS_CORRELATION_HOURS = 'login_success_correlation_hours';

    // Active Protection — controls that genuinely reject/block a backend-login source.
    public const PROTECTION_ENABLED = 'protection_enabled';
    public const PROTECTION_AUTO_BLOCK = 'protection_auto_block_enabled';
    public const PROTECTION_WINDOW_MINUTES = 'protection_window_minutes';
    public const PROTECTION_IP_THRESHOLD = 'protection_ip_threshold';
    public const PROTECTION_IP_USER_THRESHOLD = 'protection_ip_user_threshold';
    public const PROTECTION_SPRAY_THRESHOLD = 'protection_spray_threshold';
    public const PROTECTION_BLOCK_FIRST_MINUTES = 'protection_block_first_minutes';
    public const PROTECTION_BLOCK_REPEAT_MINUTES = 'protection_block_repeat_minutes';
    public const PROTECTION_BLOCK_SEVERE_MINUTES = 'protection_block_severe_minutes';
    public const PROTECTION_TRUSTED_SOURCES = 'protection_trusted_sources';
    public const PROTECTION_ATTACK_MODE = 'protection_attack_mode';
    public const PROTECTION_ATTACK_MODE_FACTOR = 'protection_attack_mode_factor';
    public const PROTECTION_DISTRIBUTED_ENABLED = 'protection_distributed_enabled';
    public const PROTECTION_DISTRIBUTED_WINDOW_SECONDS = 'protection_distributed_window_seconds';
    public const PROTECTION_DISTRIBUTED_ACCOUNT_ATTEMPTS = 'protection_distributed_account_attempts';
    public const PROTECTION_DISTRIBUTED_SOURCE_THRESHOLD = 'protection_distributed_source_threshold';
    public const PROTECTION_DISTRIBUTED_SPRAY_TARGETS = 'protection_distributed_spray_targets';
    public const PROTECTION_DISTRIBUTED_ROUTE_THRESHOLD = 'protection_distributed_route_threshold';
    public const PROTECTION_DISTRIBUTED_SITE_THRESHOLD = 'protection_distributed_site_threshold';

    public const ABUSE_ENABLED = 'request_abuse_enabled';
    public const ABUSE_WINDOW_SECONDS = 'request_abuse_window_seconds';
    public const ABUSE_PASSWORD_RESET_LIMIT = 'request_abuse_password_reset_limit';
    public const ABUSE_FRONTEND_LOGIN_LIMIT = 'request_abuse_frontend_login_limit';
    public const ABUSE_REGISTRATION_LIMIT = 'request_abuse_registration_limit';
    public const ABUSE_PUBLIC_FORM_LIMIT = 'request_abuse_public_form_limit';
    public const ABUSE_BLOCK_MINUTES = 'request_abuse_block_minutes';

    public const NOTIFICATIONS_ENABLED = 'security_notifications_enabled';
    public const NOTIFICATION_RECIPIENTS = 'security_notification_recipients';
    public const NOTIFY_BLOCKS = 'security_notification_blocks';
    public const NOTIFY_ATTACKS = 'security_notification_attacks';
    public const NOTIFY_UPLOADS = 'security_notification_uploads';
    public const NOTIFY_SUCCESS_AFTER_ATTACK = 'security_notification_success_after_attack';
    public const NOTIFICATION_COOLDOWN_MINUTES = 'security_notification_cooldown_minutes';

    public const CHALLENGE_ENABLED = 'adaptive_challenge_enabled';
    public const CHALLENGE_PROVIDER = 'adaptive_challenge_provider';
    public const CHALLENGE_REPUTATION_THRESHOLD = 'adaptive_challenge_reputation_threshold';
    public const CHALLENGE_PASS_LIFETIME = 'adaptive_challenge_pass_lifetime_minutes';
    public const LOCKDOWN_EXPIRY = 'backend_lockdown_expiry';

    public const EXTERNAL_ENABLED = 'external_enforcement_enabled';
    public const EXTERNAL_PROVIDER = 'external_enforcement_provider';
    public const EXTERNAL_AUTO_ESCALATION = 'external_auto_escalation_enabled';
    public const EXTERNAL_ESCALATION_THRESHOLD = 'external_escalation_threshold';
    public const CLOUDFLARE_ZONE_ID = 'cloudflare_zone_id';
    public const CLOUDFLARE_API_TOKEN = 'cloudflare_api_token';

    public const THREAT_ENABLED = 'threat_intelligence_enabled';
    public const THREAT_PROVIDER = 'threat_intelligence_provider';
    public const THREAT_TTL_MINUTES = 'threat_intelligence_ttl_minutes';
    public const ABUSEIPDB_API_KEY = 'abuseipdb_api_key';

    public const HARDENING_SENSITIVE_PATHS = 'hardening_sensitive_paths_enabled';
    public const HARDENING_SERVER_GUIDANCE = 'hardening_server_guidance_enabled';

    public const RISK_ACCEPTANCE_DEFAULT_EXPIRY_DAYS = 'risk_acceptance_default_expiry_days';

    public const FILE_INTEGRITY_ENABLED = 'file_integrity_enabled';
    public const FILE_EXTRA_PATHS = 'file_extra_paths';
    public const FILE_EXCLUDED_PATHS = 'file_excluded_paths';
    public const FILE_MAX_INSPECTION_BYTES = 'file_max_inspection_bytes';
    public const FILE_DEEP_SCAN = 'file_deep_scan';

    public const ADVISORY_CHECKS_ENABLED = 'advisory_checks_enabled';
    public const ADVISORY_NETWORK_ENABLED = 'advisory_network_enabled';
    public const INCLUDE_TRANSITIVE_DEPENDENCIES = 'include_transitive_dependencies';
    public const REPORT_ABANDONED_PACKAGES = 'report_abandoned_packages';

    public const REPORT_DEFAULT_RANGE = 'report_default_range';
    public const REPORT_ORGANISATION_LABEL = 'report_organisation_label';
    public const REPORT_INCLUDE_IPS = 'report_include_ips';
    public const REPORT_MASK_USERNAMES = 'report_mask_usernames';
    public const REPORT_INCLUDE_INFORMATIONAL = 'report_include_informational';

    public const PRIVACY_MASK_IPS = 'privacy_mask_ips';

    public const HIDE_PHP_VERSION_HEADER = 'hide_php_version_header';

    /** @var array<string, SettingDefinition>|null */
    private ?array $cache = null;

    /**
     * @param int $eventRetentionDefault container-parameter fallback (kept in sync with the DI extension)
     */
    public function __construct(private readonly int $eventRetentionDefault = 90)
    {
    }

    /**
     * @return array<string, SettingDefinition>
     */
    public function definitions(): array
    {
        if (null !== $this->cache) {
            return $this->cache;
        }

        $b = static fn (string $key, string $group, bool $default, bool $sec = false): SettingDefinition => new SettingDefinition($key, $group, SettingType::Bool, $default, $sec);
        $i = static fn (string $key, string $group, int $default, int $min, int $max, bool $sec = false): SettingDefinition => new SettingDefinition($key, $group, SettingType::Int, $default, $sec, $min, $max);
        $e = static fn (string $key, string $group, string $default, array $options): SettingDefinition => new SettingDefinition($key, $group, SettingType::Enum, $default, false, null, null, $options);

        $defs = [
            // general
            $b(self::ENABLED, 'general', true, true),
            $e(self::DEFAULT_DASHBOARD_RANGE, 'general', '7d', ['24h', '7d', '30d']),
            $b(self::SHOW_INFORMATIONAL, 'general', true),

            // monitoring
            $b(self::MONITORING_ENABLED, 'monitoring', true, true),
            $b(self::RECORD_LOGIN_EVENTS, 'monitoring', true, true),

            // scans
            $b(self::SCHEDULED_SCANS_ENABLED, 'scans', false, true),
            $e(self::SCAN_FREQUENCY, 'scans', 'daily', ['hourly', 'daily', 'weekly']),
            $b(self::SCHEDULED_SCAN_FILE_SCAN, 'scans', false),
            $b(self::SCHEDULED_SCAN_ADVISORY, 'scans', true),
            $b(self::FILE_SCAN_ENABLED, 'scans', true, true),

            // retention
            $i(self::EVENT_RETENTION_DAYS, 'retention', max(7, $this->eventRetentionDefault), 7, 3650, true),
            $i(self::SCAN_RETENTION_DAYS, 'retention', 365, 30, 3650, true),
            $i(self::FINDING_HISTORY_RETENTION_DAYS, 'retention', 365, 30, 3650, true),

            // login
            $i(self::LOGIN_WINDOW_DAYS, 'login', 3, 1, 30),
            $i(self::LOGIN_MIN_ATTEMPTS_USERNAME, 'login', 10, 3, 100000),
            $i(self::LOGIN_MIN_ATTEMPTS_IP, 'login', 15, 3, 100000),
            $i(self::LOGIN_DISTRIBUTED_IP_THRESHOLD, 'login', 3, 2, 1000),
            $i(self::LOGIN_MIN_USERNAMES_SPRAYING, 'login', 5, 2, 10000),
            $i(self::LOGIN_SUCCESS_AFTER_FAILURES, 'login', 10, 1, 100000),
            $i(self::LOGIN_SUCCESS_CORRELATION_HOURS, 'login', 24, 1, 168),

            // active_protection — every one of these is consumed by the runtime protection decision
            $b(self::PROTECTION_ENABLED, 'active_protection', false, true),
            $b(self::PROTECTION_AUTO_BLOCK, 'active_protection', true, true),
            $i(self::PROTECTION_WINDOW_MINUTES, 'active_protection', 15, 1, 1440, true),
            $i(self::PROTECTION_IP_THRESHOLD, 'active_protection', 20, 5, 100000, true),
            $i(self::PROTECTION_IP_USER_THRESHOLD, 'active_protection', 10, 3, 100000, true),
            $i(self::PROTECTION_SPRAY_THRESHOLD, 'active_protection', 6, 3, 10000, true),
            $i(self::PROTECTION_BLOCK_FIRST_MINUTES, 'active_protection', 15, 1, 1440, true),
            $i(self::PROTECTION_BLOCK_REPEAT_MINUTES, 'active_protection', 60, 5, 10080, true),
            $i(self::PROTECTION_BLOCK_SEVERE_MINUTES, 'active_protection', 1440, 30, 43200, true),
            new SettingDefinition(self::PROTECTION_TRUSTED_SOURCES, 'active_protection', SettingType::IpList, [], true),
            $b(self::PROTECTION_ATTACK_MODE, 'active_protection', false, true),
            $i(self::PROTECTION_ATTACK_MODE_FACTOR, 'active_protection', 4, 2, 10, true),
            $b(self::PROTECTION_DISTRIBUTED_ENABLED, 'active_protection', true, true),
            $i(self::PROTECTION_DISTRIBUTED_WINDOW_SECONDS, 'active_protection', 60, 10, 3600, true),
            $i(self::PROTECTION_DISTRIBUTED_ACCOUNT_ATTEMPTS, 'active_protection', 20, 5, 100000, true),
            $i(self::PROTECTION_DISTRIBUTED_SOURCE_THRESHOLD, 'active_protection', 8, 2, 100000, true),
            $i(self::PROTECTION_DISTRIBUTED_SPRAY_TARGETS, 'active_protection', 12, 3, 100000, true),
            $i(self::PROTECTION_DISTRIBUTED_ROUTE_THRESHOLD, 'active_protection', 20, 5, 100000, true),
            $i(self::PROTECTION_DISTRIBUTED_SITE_THRESHOLD, 'active_protection', 100, 20, 1000000, true),

            // request abuse — selected frontend actions only; no global traffic limit
            $b(self::ABUSE_ENABLED, 'request_abuse', true, true),
            $i(self::ABUSE_WINDOW_SECONDS, 'request_abuse', 300, 60, 3600, true),
            $i(self::ABUSE_PASSWORD_RESET_LIMIT, 'request_abuse', 5, 1, 1000, true),
            $i(self::ABUSE_FRONTEND_LOGIN_LIMIT, 'request_abuse', 10, 1, 1000, true),
            $i(self::ABUSE_REGISTRATION_LIMIT, 'request_abuse', 5, 1, 1000, true),
            $i(self::ABUSE_PUBLIC_FORM_LIMIT, 'request_abuse', 15, 1, 1000, true),
            $i(self::ABUSE_BLOCK_MINUTES, 'request_abuse', 10, 1, 1440, true),

            // notifications use Contao's configured mailer; no SMTP settings here
            $b(self::NOTIFICATIONS_ENABLED, 'notifications', false, true),
            new SettingDefinition(self::NOTIFICATION_RECIPIENTS, 'notifications', SettingType::Text, '', true),
            $b(self::NOTIFY_BLOCKS, 'notifications', true, true),
            $b(self::NOTIFY_ATTACKS, 'notifications', true, true),
            $b(self::NOTIFY_UPLOADS, 'notifications', true, true),
            $b(self::NOTIFY_SUCCESS_AFTER_ATTACK, 'notifications', true, true),
            $i(self::NOTIFICATION_COOLDOWN_MINUTES, 'notifications', 60, 1, 10080, true),

            // Stage 3: only the local provider is enabled; no external credentials are required.
            $b(self::CHALLENGE_ENABLED, 'adaptive_challenge', true, true),
            $e(self::CHALLENGE_PROVIDER, 'adaptive_challenge', 'local', ['local']),
            $i(self::CHALLENGE_REPUTATION_THRESHOLD, 'adaptive_challenge', 40, 10, 100, true),
            $i(self::CHALLENGE_PASS_LIFETIME, 'adaptive_challenge', 10, 1, 60, true),

            $e(self::LOCKDOWN_EXPIRY, 'incident_response', '1h', ['30m', '1h', '4h', 'manual']),

            // Stage 4: all external controls are opt-in and fail-safe.
            $b(self::EXTERNAL_ENABLED, 'external_enforcement', false, true),
            $e(self::EXTERNAL_PROVIDER, 'external_enforcement', 'none', ['none', 'cloudflare']),
            $b(self::EXTERNAL_AUTO_ESCALATION, 'external_enforcement', false, true),
            $i(self::EXTERNAL_ESCALATION_THRESHOLD, 'external_enforcement', 80, 40, 100, true),
            new SettingDefinition(self::CLOUDFLARE_ZONE_ID, 'external_enforcement', SettingType::Text, '', true),
            new SettingDefinition(self::CLOUDFLARE_API_TOKEN, 'external_enforcement', SettingType::Secret, '', true),

            $b(self::THREAT_ENABLED, 'threat_intelligence', false, true),
            $e(self::THREAT_PROVIDER, 'threat_intelligence', 'none', ['none', 'abuseipdb']),
            $i(self::THREAT_TTL_MINUTES, 'threat_intelligence', 1440, 60, 10080, true),
            new SettingDefinition(self::ABUSEIPDB_API_KEY, 'threat_intelligence', SettingType::Secret, '', true),

            $b(self::HARDENING_SENSITIVE_PATHS, 'hardening', false, true),
            $b(self::HARDENING_SERVER_GUIDANCE, 'hardening', true, true),

            // findings
            $i(self::RISK_ACCEPTANCE_DEFAULT_EXPIRY_DAYS, 'findings', 90, 0, 3650),

            // files
            $b(self::FILE_INTEGRITY_ENABLED, 'files', true, true),
            new SettingDefinition(self::FILE_EXTRA_PATHS, 'files', SettingType::Paths, []),
            new SettingDefinition(self::FILE_EXCLUDED_PATHS, 'files', SettingType::Paths, []),
            $i(self::FILE_MAX_INSPECTION_BYTES, 'files', 8 * 1024 * 1024, 64 * 1024, 64 * 1024 * 1024),
            $b(self::FILE_DEEP_SCAN, 'files', false),

            // extensions
            $b(self::ADVISORY_CHECKS_ENABLED, 'extensions', true, true),
            $b(self::ADVISORY_NETWORK_ENABLED, 'extensions', true, true),
            $b(self::INCLUDE_TRANSITIVE_DEPENDENCIES, 'extensions', true),
            $b(self::REPORT_ABANDONED_PACKAGES, 'extensions', true),

            // reports
            $e(self::REPORT_DEFAULT_RANGE, 'reports', '30d', ['today', '24h', '7d', '30d', '90d']),
            new SettingDefinition(self::REPORT_ORGANISATION_LABEL, 'reports', SettingType::Text, ''),
            $b(self::REPORT_INCLUDE_IPS, 'reports', true),
            $b(self::REPORT_MASK_USERNAMES, 'reports', false),
            $b(self::REPORT_INCLUDE_INFORMATIONAL, 'reports', false),

            // privacy
            $b(self::PRIVACY_MASK_IPS, 'privacy', false, true),

            // advanced
            // Removes PHP's X-Powered-By version header from every response the application sends.
            $b(self::HIDE_PHP_VERSION_HEADER, 'advanced', false, true),
        ];

        $indexed = [];
        foreach ($defs as $def) {
            $indexed[$def->key] = $def;
        }

        return $this->cache = $indexed;
    }

    public function get(string $key): ?SettingDefinition
    {
        return $this->definitions()[$key] ?? null;
    }

    /**
     * @return array<string, list<SettingDefinition>> group => definitions, in GROUPS order
     */
    public function byGroup(): array
    {
        $groups = array_fill_keys(self::GROUPS, []);

        foreach ($this->definitions() as $def) {
            $groups[$def->group][] = $def;
        }

        return array_filter($groups);
    }

    /**
     * @return array<string, mixed>
     */
    public function defaults(): array
    {
        $out = [];

        foreach ($this->definitions() as $def) {
            $out[$def->key] = $def->default;
        }

        return $out;
    }
}
