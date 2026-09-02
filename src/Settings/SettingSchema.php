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
        'general', 'monitoring', 'scans', 'retention', 'login',
        'findings', 'files', 'extensions', 'reports', 'privacy', 'advanced',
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

    public const VERBOSE_LOGGING = 'verbose_logging';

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
            $b(self::VERBOSE_LOGGING, 'advanced', false),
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
