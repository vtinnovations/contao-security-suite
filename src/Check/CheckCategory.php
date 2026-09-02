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

namespace Vtinnovations\ContaoSecuritySuite\Check;

use Vtinnovations\ContaoSecuritySuite\Navigation\SecuritySuiteModule;

/**
 * The security domains the score is broken down into. A check declares one of
 * these; the scoring service aggregates per domain. This is the single source
 * for the dashboard's "Security score breakdown".
 */
final class CheckCategory
{
    public const CONTAO_CORE = 'contao_core';
    public const EXTENSIONS = 'extensions';
    public const AUTHENTICATION = 'authentication';
    public const HTTP_HEADERS = 'http_headers';
    public const CSP = 'csp';
    public const SERVER_CONFIGURATION = 'server_configuration';
    public const FILE_SECURITY = 'file_security';
    public const USER_SECURITY = 'user_security';
    public const SSL_TLS = 'ssl_tls';
    public const MONITORING = 'monitoring';

    /**
     * id => [translation label key, deep-link backend module].
     *
     * Order here is the display order in the breakdown.
     */
    private const DOMAINS = [
        self::CONTAO_CORE => ['contaoCore', SecuritySuiteModule::System->value],
        self::EXTENSIONS => ['extensions', SecuritySuiteModule::Extensions->value],
        self::AUTHENTICATION => ['authentication', SecuritySuiteModule::Login->value],
        self::HTTP_HEADERS => ['httpHeaders', SecuritySuiteModule::Headers->value],
        self::CSP => ['csp', SecuritySuiteModule::Csp->value],
        self::SERVER_CONFIGURATION => ['serverConfiguration', SecuritySuiteModule::System->value],
        self::FILE_SECURITY => ['fileSecurity', SecuritySuiteModule::Files->value],
        self::USER_SECURITY => ['userSecurity', SecuritySuiteModule::Users->value],
        self::SSL_TLS => ['sslTls', SecuritySuiteModule::Headers->value],
        self::MONITORING => ['monitoring', SecuritySuiteModule::Events->value],
    ];

    /**
     * @return list<string>
     */
    public static function ids(): array
    {
        return array_keys(self::DOMAINS);
    }

    public static function labelKey(string $id): string
    {
        return self::DOMAINS[$id][0] ?? $id;
    }

    public static function targetModule(string $id): ?string
    {
        return self::DOMAINS[$id][1] ?? null;
    }

    public static function exists(string $id): bool
    {
        return isset(self::DOMAINS[$id]);
    }
}
