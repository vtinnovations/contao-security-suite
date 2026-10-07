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
        // security_headers: HeaderRemediationHandler (recommended preset). hsts: HstsRemediationHandler
        // (moderate, never maximum). https_context: HttpsRootRemediationHandler (tl_page.useSSL, only with
        // proof that https:// works). conflicts: another layer (Apache/nginx/Plesk/CDN) owns the duplicate
        // value and the application cannot win against it — Assisted with the exact header, observed
        // values, likely source and action.
        'headers.security_headers' => [RemediationClass::AutoConfirm, 'module:security_suite_headers', 'headerMissing'],
        'headers.conflicts' => [RemediationClass::Assisted, 'module:security_suite_headers', 'headerConflict'],
        'headers.hsts' => [RemediationClass::AutoConfirm, 'module:security_suite_headers', 'hsts'],
        'headers.https_context' => [RemediationClass::AutoConfirm, 'module:security_suite_headers', 'https'],

        // ---- CSP -------------------------------------------------------
        // configuration: CspBaselineRemediationHandler. policy_quality: CspReportingRemediationHandler
        // (re-applies the root's own compiled policy). inline_styles: CspInlineStyleRemediationHandler
        // (legacy blanket style opt-in → scoped style-src-attr, only where the parser supports it).
        'csp.configuration' => [RemediationClass::AutoConfirm, 'module:security_suite_csp', 'cspConfigure'],
        'csp.policy_quality' => [RemediationClass::AutoConfirm, 'module:security_suite_csp', 'cspTighten'],
        'csp.inline_styles' => [RemediationClass::AutoConfirm, 'module:security_suite_csp', 'cspInline'],

        // ---- Users & Access ------------------------------------------
        // Human decisions: nobody is enrolled in 2FA and no permission is removed on someone's behalf.
        // The guidance deep-links to the exact user / group.
        'authentication.backend_2fa' => [RemediationClass::Assisted, 'module:user', 'twoFactor'],
        'users.admin_hygiene' => [RemediationClass::Assisted, 'module:user', 'adminHygiene'],
        'ssl_tls.certificate_health' => [RemediationClass::Manual, 'module:security_suite_headers', 'tlsCertificate'],
        'users.privileged_groups' => [RemediationClass::Assisted, 'module:group', 'privilegedGroups'],
        // Contao's CSRF protection cannot be re-enabled from within the application when its token
        // manager is missing from the container — that is a bundle / infrastructure problem.
        'authentication.request_token' => [RemediationClass::Manual, null, 'requestToken'],

        // ---- Files -------------------------------------------------
        // sensitive_exposure / suspicious: quarantine (reversible). permissions: clear world-write on the
        // named files only. integrity: never a "fix" — there is no trusted copy to restore and accepting the
        // baseline would hide a possible compromise, so it stays Assisted (inspect / quarantine added files /
        // accept the baseline as a separate administrator decision).
        'files.sensitive_exposure' => [RemediationClass::AutoConfirm, 'module:security_suite_files', 'fileExposure'],
        'files.suspicious' => [RemediationClass::AutoConfirm, 'module:security_suite_files', 'fileSuspicious'],
        'files.permissions' => [RemediationClass::AutoConfirm, 'module:security_suite_files', 'filePermissions'],
        'files.integrity' => [RemediationClass::Assisted, 'module:security_suite_files', 'fileIntegrity'],

        // ---- Extensions --------------------------------------------
        // known_vulnerabilities: constrained `composer update <pkg>` with dry-run guard + audit proof.
        // composer_integrity: `composer install` from the lock. abandoned: replacing a package is a
        // compatibility decision — Assisted with the replacement Composer names.
        'extensions.known_vulnerabilities' => [RemediationClass::AutoConfirm, 'module:security_suite_extensions', 'vulnerablePackage'],
        'extensions.abandoned' => [RemediationClass::Assisted, 'module:security_suite_extensions', 'abandonedPackage'],
        'extensions.composer_integrity' => [RemediationClass::AutoConfirm, 'module:security_suite_extensions', 'composerIntegrity'],

        // ---- System ----------------------------------------------
        // app_debug: APP_DEBUG=0 in .env.local. php_runtime / session_cookies: project-local .user.ini (+ the
        // X-Powered-By suppression setting). trusted_proxies depends on the real network in front of the site —
        // Assisted. php_version / contao.version need an upgrade by a person.
        'server.app_debug' => [RemediationClass::AutoConfirm, 'module:security_suite_system', 'appDebug'],
        'server.php_version' => [RemediationClass::Manual, 'module:security_suite_system', 'phpVersion'],
        'system.php_runtime' => [RemediationClass::AutoConfirm, 'module:security_suite_system', 'phpRuntime'],
        'system.session_cookies' => [RemediationClass::AutoConfirm, 'module:security_suite_system', 'sessionCookies'],
        'system.trusted_proxies' => [RemediationClass::Assisted, 'module:security_suite_system', 'trustedProxies'],
        'contao.version' => [RemediationClass::Manual, 'module:security_suite_system', 'contaoVersion'],

        // ---- Settings / Suite ------------------------------------
        'suite.hardening' => [RemediationClass::AutoSafe, 'module:security_suite_settings', null],

        // ---- Monitoring / Login ---------------------------------
        'users.inventory' => [RemediationClass::None, null, null],
    ];

    /**
     * The row / detail action label for a finding the Suite cannot run itself — the most specific
     * verb for what the administrator has to do ("Configure 2FA", "Review permissions", …).
     */
    private const ROW_LABELS = [
        'authentication.backend_2fa' => 'configureTwoFactor',
        'users.admin_hygiene' => 'reviewPermissions',
        'users.privileged_groups' => 'reviewPermissions',
        'files.integrity' => 'inspectChanges',
        'extensions.abandoned' => 'resolvePackage',
        'headers.conflicts' => 'viewInstructions',
        'system.trusted_proxies' => 'viewInstructions',
    ];

    /** The specific action label key for a non-automatic finding, or null for the generic one. */
    public function rowLabelKey(string $checkKey): ?string
    {
        return self::ROW_LABELS[$checkKey] ?? (RemediationClass::Manual === $this->classFor($checkKey) ? 'viewInstructions' : null);
    }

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
            'group' => 'openUserGroups',
            SecuritySuiteModule::Csp->value => 'openCsp',
            SecuritySuiteModule::Headers->value => 'openHeaders',
            SecuritySuiteModule::Files->value => 'openFiles',
            SecuritySuiteModule::Extensions->value => 'openExtensions',
            SecuritySuiteModule::Settings->value => 'openSettings',
            SecuritySuiteModule::System->value => 'openSystem',
            default => null,
        };
    }
}
