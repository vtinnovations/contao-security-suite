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

namespace Vtinnovations\ContaoSecuritySuite\Remediation;

use Vtinnovations\ContaoSecuritySuite\Enum\RemediationClass;
use Vtinnovations\ContaoSecuritySuite\Navigation\SecuritySuiteModule;

/**
 * The single, explicit classification of every implemented security check into
 * a {@see RemediationClass}, plus — for the checks with no automatic handler —
 * the shortest manual path (a Contao backend deep-link and/or exact steps).
 *
 * A check whose key is absent here defaults to {@see RemediationClass::Manual}
 * with no assist link, so a new check is never silently treated as auto-fixable.
 */
final class RemediationCatalog
{
    /**
     * checkKey => [class, assistUrlBuilder|null, instructionKey|null]
     * assistUrlBuilder: 'module:<do>' resolves to a Contao backend module link.
     *
     * @var array<string, array{0: RemediationClass, 1: ?string, 2: ?string}>
     */
    private const MAP = [
        // ---- HTTP Headers ------------------------------------------------
        'headers.security_headers' => [RemediationClass::AutoConfirm, null, null],
        'headers.conflicts' => [RemediationClass::Assisted, 'module:security_suite_headers', 'headerConflict'],
        'headers.hsts' => [RemediationClass::Assisted, 'module:security_suite_headers', 'hsts'],
        'headers.https_context' => [RemediationClass::Manual, 'module:security_suite_headers', 'https'],

        // ---- CSP -------------------------------------------------------
        // csp.configuration is backed by CspBaselineRemediationHandler (AUTO_CONFIRM): it enables
        // an enforcing per-root CSP from the Security Suite's own architecture. The assist link
        // stays for the ambiguous case (a root with an existing non-Suite policy) (#13).
        'csp.configuration' => [RemediationClass::AutoConfirm, 'module:security_suite_csp', 'cspConfigure'],
        'csp.policy_quality' => [RemediationClass::AutoConfirm, 'module:security_suite_csp', 'cspTighten'],
        'csp.inline_styles' => [RemediationClass::Assisted, 'module:security_suite_csp', 'cspInline'],

        // ---- Users & Access ------------------------------------------
        'authentication.backend_2fa' => [RemediationClass::Assisted, 'module:user', 'twoFactor'],
        'users.admin_hygiene' => [RemediationClass::Assisted, 'module:user', 'adminHygiene'],
        'users.privileged_groups' => [RemediationClass::Assisted, 'module:user_group', 'privilegedGroups'],
        'authentication.request_token' => [RemediationClass::Manual, null, 'requestToken'],

        // ---- Files -------------------------------------------------
        // files.sensitive_exposure is backed by SensitiveFileRemediationHandler (AUTO_CONFIRM):
        // it moves each exposed file into the non-public quarantine area. Deletion stays a
        // deliberate per-file action on the Files screen. The assist link and instruction stay
        // for the files the handler will not touch (#4).
        'files.sensitive_exposure' => [RemediationClass::AutoConfirm, 'module:security_suite_files', 'fileExposure'],
        'files.suspicious' => [RemediationClass::Manual, 'module:security_suite_files', 'fileSuspicious'],
        'files.permissions' => [RemediationClass::Assisted, 'module:security_suite_files', 'filePermissions'],
        'files.integrity' => [RemediationClass::Manual, 'module:security_suite_files', 'fileIntegrity'],

        // ---- Extensions --------------------------------------------
        'extensions.known_vulnerabilities' => [RemediationClass::Assisted, 'module:security_suite_extensions', 'vulnerablePackage'],
        'extensions.abandoned' => [RemediationClass::Assisted, 'module:security_suite_extensions', 'abandonedPackage'],
        'extensions.composer_integrity' => [RemediationClass::Assisted, null, 'composerIntegrity'],

        // ---- System ----------------------------------------------
        'server.app_debug' => [RemediationClass::Manual, null, 'appDebug'],
        'server.php_version' => [RemediationClass::Manual, null, 'phpVersion'],
        'system.php_runtime' => [RemediationClass::Manual, null, 'phpRuntime'],
        'system.session_cookies' => [RemediationClass::Manual, null, 'sessionCookies'],
        'system.trusted_proxies' => [RemediationClass::Manual, null, 'trustedProxies'],
        'contao.version' => [RemediationClass::Manual, null, 'contaoVersion'],

        // ---- Settings / Suite ------------------------------------
        'suite.hardening' => [RemediationClass::AutoSafe, 'module:security_suite_settings', null],

        // ---- Monitoring / Login ---------------------------------
        'users.inventory' => [RemediationClass::None, null, null],
    ];

    public function classFor(string $checkKey): RemediationClass
    {
        return self::MAP[$checkKey][0] ?? RemediationClass::Manual;
    }

    public function isKnown(string $checkKey): bool
    {
        return isset(self::MAP[$checkKey]);
    }

    /**
     * The Contao backend module `do=` value to deep-link the administrator to,
     * or null when there is no single screen.
     */
    public function assistModule(string $checkKey): ?string
    {
        $target = self::MAP[$checkKey][1] ?? null;

        return null !== $target && str_starts_with($target, 'module:') ? substr($target, 7) : null;
    }

    /** Translation key under MSC.securitySuite.remediation.manual for the manual guidance. */
    public function instructionKey(string $checkKey): ?string
    {
        return self::MAP[$checkKey][2] ?? null;
    }

    /**
     * @return array<string, RemediationClass>
     */
    public function all(): array
    {
        $out = [];

        foreach (self::MAP as $key => $entry) {
            $out[$key] = $entry[0];
        }

        return $out;
    }

    /**
     * The label key for the assist button ("Open Contao user settings", etc.).
     */
    public function assistLabelKey(string $checkKey): ?string
    {
        return match ($this->assistModule($checkKey)) {
            'user' => 'openUsers',
            'user_group' => 'openUserGroups',
            SecuritySuiteModule::Csp->value => 'openCsp',
            SecuritySuiteModule::Headers->value => 'openHeaders',
            SecuritySuiteModule::Files->value => 'openFiles',
            SecuritySuiteModule::Extensions->value => 'openExtensions',
            SecuritySuiteModule::Settings->value => 'openSettings',
            default => null,
        };
    }
}
