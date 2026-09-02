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
use Vtinnovations\ContaoSecuritySuite\System\SystemInspector;

/**
 * Session-cookie hardening from the live php.ini:
 *
 *  - cookie_httponly off               -> warning (medium): cookie readable by JS
 *  - cookie_secure off while on HTTPS   -> warning (medium): cookie sent over http
 *  - cookie_samesite none / unset       -> warning (low): cross-site cookie
 *
 * When the current request is not HTTPS the "secure" flag cannot be judged
 * reliably, so it is reported as context rather than a finding.
 */
final class SessionCookieSecurityCheck implements SecurityCheck
{
    private const WEIGHT = 12;

    public function __construct(private readonly SystemInspector $system)
    {
    }

    public function key(): string
    {
        return 'system.session_cookies';
    }

    public function category(): string
    {
        return CheckCategory::SERVER_CONFIGURATION;
    }

    public function run(): CheckResult
    {
        $cookies = $this->system->sessionCookies();
        $https = $this->system->isHttps();

        $evidence = [
            'session.cookie_secure: '.($cookies['secure'] ? 'On' : 'Off'),
            'session.cookie_httponly: '.($cookies['httponly'] ? 'On' : 'Off'),
            'session.cookie_samesite: '.('' !== $cookies['samesite'] ? $cookies['samesite'] : 'not set'),
            'Current request scheme: '.(null === $https ? 'unknown' : ($https ? 'https' : 'http')),
        ];

        $problems = [];
        $severity = Severity::Low;

        if (!$cookies['httponly']) {
            $problems[] = 'session.cookie_httponly is Off — the session cookie can be read by JavaScript (XSS session theft).';
            $severity = Severity::Medium;
        }

        if (!$cookies['secure'] && true === $https) {
            $problems[] = 'session.cookie_secure is Off while the site is served over HTTPS — the cookie can leak over an http:// request.';
            $severity = Severity::Medium;
        }

        if (!\in_array($cookies['samesite'], ['lax', 'strict'], true)) {
            $problems[] = 'session.cookie_samesite is '.('none' === $cookies['samesite'] ? '"None"' : 'not set').' — set it to Lax or Strict.';
        }

        if ([] === $problems) {
            return CheckResult::passed(
                $this->key(),
                CheckCategory::SERVER_CONFIGURATION,
                self::WEIGHT,
                'Session cookies are configured securely',
                'The session cookie is HttpOnly, SameSite is Lax or Strict, and it is marked Secure where the request scheme allows that to be assessed.',
                $evidence,
            );
        }

        return CheckResult::warning(
            $this->key(),
            CheckCategory::SERVER_CONFIGURATION,
            self::WEIGHT,
            $severity,
            'Session cookie configuration can be hardened',
            implode(' ', $problems),
            $evidence,
            'php.ini (session.*)',
            RemediationType::Manual,
        );
    }
}
