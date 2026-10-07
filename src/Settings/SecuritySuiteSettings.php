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

use Vtinnovations\ContaoSecuritySuite\Enum\EventType;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\LoginIntelligence\DetectionThresholds;
use Vtinnovations\ContaoSecuritySuite\Persistence\RetentionPolicy;
use Vtinnovations\ContaoSecuritySuite\Protection\ProtectionConfig;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;

/**
 * The single typed entry point for Security Suite configuration.
 *
 *  - reads merge the stored value (tl_secsuite_setting) over the coded default
 *    from {@see SettingSchema}, so a fresh install behaves exactly as before;
 *  - {@see self::update()} validates and normalises every value against the
 *    schema, persists only what actually changed, writes security-relevant
 *    changes to the change history and records one security event for them;
 *  - it also hands out the derived {@see DetectionThresholds} and
 *    {@see RetentionPolicy} the login-intelligence and purge services consume,
 *    so changing a threshold here genuinely changes their behaviour.
 *
 * No setting key exists outside {@see SettingSchema}; nothing else in the bundle
 * touches the settings table.
 */
final class SecuritySuiteSettings
{
    /** @var array<string, mixed>|null */
    private ?array $resolved = null;

    public function __construct(
        private readonly SettingSchema $schema,
        private readonly SettingsRepository $repository,
        private readonly SettingsChangeLog $changeLog,
        private readonly PathSanitizer $paths,
        private readonly SecurityEventRepository $events,
        private readonly ?string $secret = null,
        private readonly ?\Vtinnovations\ContaoSecuritySuite\Edition\EntitlementPolicy $entitlement = null,
    ) {
    }

    // ---- generic access ----------------------------------------------------

    public function get(string $key): mixed
    {
        return $this->resolveAll()[$key] ?? ($this->schema->get($key)?->default);
    }

    /**
     * @return array<string, mixed>
     */
    public function all(): array
    {
        return $this->resolveAll();
    }

    public function isStored(string $key): bool
    {
        return \array_key_exists($key, $this->repository->all());
    }

    // ---- typed getters ---------------------------------------------------

    public function isEnabled(): bool
    {
        return (bool) $this->get(SettingSchema::ENABLED);
    }

    public function monitoringEnabled(): bool
    {
        return $this->isEnabled() && (bool) $this->get(SettingSchema::MONITORING_ENABLED);
    }

    public function recordLoginEvents(): bool
    {
        return $this->monitoringEnabled() && (bool) $this->get(SettingSchema::RECORD_LOGIN_EVENTS);
    }

    public function defaultDashboardRange(): string
    {
        return (string) $this->get(SettingSchema::DEFAULT_DASHBOARD_RANGE);
    }

    public function showInformationalFindings(): bool
    {
        return (bool) $this->get(SettingSchema::SHOW_INFORMATIONAL);
    }

    public function scheduledScansEnabled(): bool
    {
        return $this->isEnabled() && (bool) $this->get(SettingSchema::SCHEDULED_SCANS_ENABLED);
    }

    public function scanFrequency(): string
    {
        return (string) $this->get(SettingSchema::SCAN_FREQUENCY);
    }

    public function scheduledScanIncludesFileScan(): bool
    {
        return (bool) $this->get(SettingSchema::SCHEDULED_SCAN_FILE_SCAN);
    }

    public function scheduledScanIncludesAdvisory(): bool
    {
        return (bool) $this->get(SettingSchema::SCHEDULED_SCAN_ADVISORY);
    }

    public function fileScanEnabled(): bool
    {
        return (bool) $this->get(SettingSchema::FILE_SCAN_ENABLED);
    }

    public function fileIntegrityEnabled(): bool
    {
        return (bool) $this->get(SettingSchema::FILE_INTEGRITY_ENABLED);
    }

    /**
     * @return list<string>
     */
    public function fileExtraPaths(): array
    {
        return $this->cleanPaths($this->get(SettingSchema::FILE_EXTRA_PATHS));
    }

    /**
     * @return list<string>
     */
    public function fileExcludedPaths(): array
    {
        return $this->cleanPaths($this->get(SettingSchema::FILE_EXCLUDED_PATHS));
    }

    public function fileMaxInspectionBytes(): int
    {
        return (int) $this->get(SettingSchema::FILE_MAX_INSPECTION_BYTES);
    }

    public function fileDeepScan(): bool
    {
        return (bool) $this->get(SettingSchema::FILE_DEEP_SCAN);
    }

    public function advisoryChecksEnabled(): bool
    {
        return (bool) $this->get(SettingSchema::ADVISORY_CHECKS_ENABLED);
    }

    public function advisoryNetworkEnabled(): bool
    {
        return $this->advisoryChecksEnabled() && (bool) $this->get(SettingSchema::ADVISORY_NETWORK_ENABLED);
    }

    public function includeTransitiveDependencies(): bool
    {
        return (bool) $this->get(SettingSchema::INCLUDE_TRANSITIVE_DEPENDENCIES);
    }

    public function reportAbandonedPackages(): bool
    {
        return (bool) $this->get(SettingSchema::REPORT_ABANDONED_PACKAGES);
    }

    public function riskAcceptanceDefaultExpiryDays(): int
    {
        return (int) $this->get(SettingSchema::RISK_ACCEPTANCE_DEFAULT_EXPIRY_DAYS);
    }

    public function reportDefaultRange(): string
    {
        return (string) $this->get(SettingSchema::REPORT_DEFAULT_RANGE);
    }

    public function organisationLabel(): string
    {
        return (string) $this->get(SettingSchema::REPORT_ORGANISATION_LABEL);
    }

    public function reportIncludeIps(): bool
    {
        return (bool) $this->get(SettingSchema::REPORT_INCLUDE_IPS);
    }

    public function reportMaskUsernames(): bool
    {
        return (bool) $this->get(SettingSchema::REPORT_MASK_USERNAMES);
    }

    public function reportIncludeInformational(): bool
    {
        return (bool) $this->get(SettingSchema::REPORT_INCLUDE_INFORMATIONAL);
    }

    public function hidePhpVersionHeader(): bool
    {
        return (bool) $this->get(SettingSchema::HIDE_PHP_VERSION_HEADER);
    }

    public function maskIps(): bool
    {
        return (bool) $this->get(SettingSchema::PRIVACY_MASK_IPS);
    }

    public function adaptiveChallengeEnabled(): bool
    {
        return (bool) $this->get(SettingSchema::CHALLENGE_ENABLED);
    }

    public function adaptiveChallengeProvider(): string
    {
        return (string) $this->get(SettingSchema::CHALLENGE_PROVIDER);
    }

    public function adaptiveChallengeThreshold(): int
    {
        return (int) $this->get(SettingSchema::CHALLENGE_REPUTATION_THRESHOLD);
    }

    public function adaptiveChallengePassLifetimeMinutes(): int
    {
        return (int) $this->get(SettingSchema::CHALLENGE_PASS_LIFETIME);
    }

    public function backendLockdownExpiry(): string
    {
        return (string) $this->get(SettingSchema::LOCKDOWN_EXPIRY);
    }

    public function externalEnforcementEnabled(): bool
    {
        return (bool) $this->get(SettingSchema::EXTERNAL_ENABLED);
    }

    public function externalEnforcementProvider(): string
    {
        return (string) $this->get(SettingSchema::EXTERNAL_PROVIDER);
    }

    public function externalAutoEscalationEnabled(): bool
    {
        return (bool) $this->get(SettingSchema::EXTERNAL_AUTO_ESCALATION);
    }

    public function externalEscalationThreshold(): int
    {
        return (int) $this->get(SettingSchema::EXTERNAL_ESCALATION_THRESHOLD);
    }

    public function cloudflareZoneId(): string
    {
        return trim((string) $this->get(SettingSchema::CLOUDFLARE_ZONE_ID));
    }

    public function cloudflareApiToken(): string
    {
        return (string) $this->get(SettingSchema::CLOUDFLARE_API_TOKEN);
    }

    public function threatIntelligenceEnabled(): bool
    {
        return (bool) $this->get(SettingSchema::THREAT_ENABLED);
    }

    public function threatIntelligenceProvider(): string
    {
        return (string) $this->get(SettingSchema::THREAT_PROVIDER);
    }

    public function threatIntelligenceTtlMinutes(): int
    {
        return (int) $this->get(SettingSchema::THREAT_TTL_MINUTES);
    }

    public function abuseIpDbApiKey(): string
    {
        return (string) $this->get(SettingSchema::ABUSEIPDB_API_KEY);
    }

    public function sensitivePathProtectionEnabled(): bool
    {
        return (bool) $this->get(SettingSchema::HARDENING_SENSITIVE_PATHS);
    }

    public function serverGuidanceEnabled(): bool
    {
        return (bool) $this->get(SettingSchema::HARDENING_SERVER_GUIDANCE);
    }

    public function scanHistoryRetentionDays(): int
    {
        return (int) $this->get(SettingSchema::SCAN_RETENTION_DAYS);
    }

    public function findingHistoryRetentionDays(): int
    {
        return (int) $this->get(SettingSchema::FINDING_HISTORY_RETENTION_DAYS);
    }

    // ---- derived configuration objects ---------------------------------

    public function detectionThresholds(): DetectionThresholds
    {
        return new DetectionThresholds(
            windowDays: (int) $this->get(SettingSchema::LOGIN_WINDOW_DAYS),
            minAttemptsPerUsername: (int) $this->get(SettingSchema::LOGIN_MIN_ATTEMPTS_USERNAME),
            minAttemptsPerIp: (int) $this->get(SettingSchema::LOGIN_MIN_ATTEMPTS_IP),
            distributedIpThreshold: (int) $this->get(SettingSchema::LOGIN_DISTRIBUTED_IP_THRESHOLD),
            minUsernamesForSpraying: (int) $this->get(SettingSchema::LOGIN_MIN_USERNAMES_SPRAYING),
            successAfterFailuresThreshold: (int) $this->get(SettingSchema::LOGIN_SUCCESS_AFTER_FAILURES),
            successCorrelationHours: (int) $this->get(SettingSchema::LOGIN_SUCCESS_CORRELATION_HOURS),
        );
    }

    public function retentionPolicy(): RetentionPolicy
    {
        return new RetentionPolicy((int) $this->get(SettingSchema::EVENT_RETENTION_DAYS));
    }

    /**
     * The Active Protection configuration the backend-login protection layer consumes. Every
     * threshold and duration here genuinely changes what the protection listener does.
     */
    public function protectionConfig(): ProtectionConfig
    {
        return new ProtectionConfig(
            enabled: (bool) $this->get(SettingSchema::PROTECTION_ENABLED),
            autoBlock: (bool) $this->get(SettingSchema::PROTECTION_AUTO_BLOCK),
            attackMode: (bool) $this->get(SettingSchema::PROTECTION_ATTACK_MODE),
            attackModeFactor: max(2, (int) $this->get(SettingSchema::PROTECTION_ATTACK_MODE_FACTOR)),
            windowSeconds: max(60, (int) $this->get(SettingSchema::PROTECTION_WINDOW_MINUTES) * 60),
            ipThreshold: (int) $this->get(SettingSchema::PROTECTION_IP_THRESHOLD),
            ipUsernameThreshold: (int) $this->get(SettingSchema::PROTECTION_IP_USER_THRESHOLD),
            sprayThreshold: (int) $this->get(SettingSchema::PROTECTION_SPRAY_THRESHOLD),
            firstBlockSeconds: (int) $this->get(SettingSchema::PROTECTION_BLOCK_FIRST_MINUTES) * 60,
            repeatBlockSeconds: (int) $this->get(SettingSchema::PROTECTION_BLOCK_REPEAT_MINUTES) * 60,
            severeBlockSeconds: (int) $this->get(SettingSchema::PROTECTION_BLOCK_SEVERE_MINUTES) * 60,
            trustedSources: array_values(array_filter(array_map('strval', (array) $this->get(SettingSchema::PROTECTION_TRUSTED_SOURCES)))),
            distributedEnabled: (bool) $this->get(SettingSchema::PROTECTION_DISTRIBUTED_ENABLED),
            distributedWindowSeconds: max(10, min(3600, (int) $this->get(SettingSchema::PROTECTION_DISTRIBUTED_WINDOW_SECONDS))),
            distributedAccountAttempts: (int) $this->get(SettingSchema::PROTECTION_DISTRIBUTED_ACCOUNT_ATTEMPTS),
            distributedSourceThreshold: (int) $this->get(SettingSchema::PROTECTION_DISTRIBUTED_SOURCE_THRESHOLD),
            distributedSprayTargets: (int) $this->get(SettingSchema::PROTECTION_DISTRIBUTED_SPRAY_TARGETS),
            distributedRouteThreshold: (int) $this->get(SettingSchema::PROTECTION_DISTRIBUTED_ROUTE_THRESHOLD),
            distributedSiteThreshold: (int) $this->get(SettingSchema::PROTECTION_DISTRIBUTED_SITE_THRESHOLD),
        );
    }

    // ---- update ---------------------------------------------------------

    /**
     * @param array<string, mixed> $rawValues submitted key => raw value (checkboxes: absent = false)
     */
    public function update(array $rawValues, string $actor): SettingsUpdateResult
    {
        // Defence in depth: changing Security Suite configuration is Pro, whichever caller reaches it
        // (null = not gated, for the unit tests that exercise the store itself).
        $this->entitlement?->mustAllow(\Vtinnovations\ContaoSecuritySuite\Edition\EntitlementPolicy::SETTINGS);

        $current = $this->resolveAll();
        $toStore = [];
        $changed = [];
        $securityChanges = [];
        $errors = [];

        foreach ($this->schema->definitions() as $key => $def) {
            // Checkboxes never submit when unchecked; only treat a bool as
            // "set to false" when the form actually included the group marker.
            $submitted = \array_key_exists($key, $rawValues)
                || (SettingType::Bool === $def->type && isset($rawValues['__group_'.$def->group]));

            if (!$submitted) {
                continue;
            }

            $raw = $rawValues[$key] ?? (SettingType::Bool === $def->type ? '0' : null);
            $parsed = $def->parse($raw);

            if (null === $parsed) {
                $errors[] = \sprintf('"%s": value rejected (out of range or invalid).', $key);

                continue;
            }

            if (SettingSchema::NOTIFICATION_RECIPIENTS === $key) {
                $addresses = array_values(array_filter(array_map('trim', preg_split('/[;,\r\n]+/', (string) $parsed) ?: [])));
                if (count($addresses) > 10 || [] !== array_filter($addresses, static fn (string $address): bool => false === filter_var($address, FILTER_VALIDATE_EMAIL))) {
                    $errors[] = '"'.SettingSchema::NOTIFICATION_RECIPIENTS.'": one or more addresses are invalid.';
                    continue;
                }
                $parsed = implode(', ', $addresses);
            }

            if (SettingType::Paths === $def->type) {
                $result = $this->paths->sanitizeAll((array) $parsed);
                $errors = array_merge($errors, $result['errors']);
                $parsed = $result['paths'];
            }

            // A blank secret means "leave the existing credential unchanged".
            if (SettingType::Secret === $def->type && '' === (string) $parsed && '' !== (string) ($current[$key] ?? '')) {
                continue;
            }

            if ($this->normalise($parsed) === $this->normalise($current[$key] ?? $def->default)) {
                continue;
            }

            $storedValue = $def->serialize($parsed);
            if (SettingType::Secret === $def->type) {
                $storedValue = (new SecretCipher($this->secret))->encrypt($storedValue);
                if (null === $storedValue) {
                    $errors[] = sprintf('"%s": encrypted secret storage is unavailable.', $key);
                    continue;
                }
            }

            $toStore[$key] = $storedValue;
            $changed[] = $key;

            if ($def->securityRelevant) {
                $securityChanges[] = $key;
                $this->changeLog->record(
                    $key,
                    $def->group,
                    SettingType::Secret === $def->type ? '[configured]' : $def->loggable($current[$key] ?? $def->default),
                    SettingType::Secret === $def->type ? '[configured]' : $def->loggable($parsed),
                    $actor,
                );
            }
        }

        if ([] !== $toStore) {
            $this->repository->saveMany($toStore, $actor);
            $this->resolved = null;
        }

        if ([] !== $securityChanges) {
            $this->events->recordEvent(
                EventType::SettingsChanged,
                Severity::Info,
                'info',
                'settings',
                \sprintf('Security Suite settings changed by %s: %s', $actor, implode(', ', $securityChanges)),
                ['keys' => implode(',', $securityChanges), 'actor' => $actor],
            );
        }

        return new SettingsUpdateResult($changed, $securityChanges, array_values(array_unique($errors)));
    }

    // ---- internals ----------------------------------------------------

    /**
     * @return array<string, mixed>
     */
    private function resolveAll(): array
    {
        if (null !== $this->resolved) {
            return $this->resolved;
        }

        $stored = $this->repository->all();
        $out = [];

        foreach ($this->schema->definitions() as $key => $def) {
            $value = \array_key_exists($key, $stored) ? $def->deserialize($stored[$key]) : $def->default;
            if (SettingType::Secret === $def->type && \array_key_exists($key, $stored)) {
                $value = (new SecretCipher($this->secret))->decrypt((string) $stored[$key]) ?? '';
            }
            $out[$key] = $value;
        }

        return $this->resolved = $out;
    }

    /**
     * @return list<string>
     */
    private function cleanPaths(mixed $value): array
    {
        return $this->paths->sanitizeAll((array) $value)['paths'];
    }

    private function normalise(mixed $value): string
    {
        if (\is_array($value)) {
            $copy = array_values($value);
            sort($copy);

            return implode("\n", $copy);
        }

        if (\is_bool($value)) {
            return $value ? '1' : '0';
        }

        return (string) $value;
    }
}
