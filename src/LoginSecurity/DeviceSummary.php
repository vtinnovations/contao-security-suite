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

namespace Vtinnovations\ContaoSecuritySuite\LoginSecurity;

/**
 * A coarse, best-effort "Browser on OS" label derived from a User-Agent string.
 * Deliberately conservative: it never surfaces the raw UA, never claims a
 * precise version, and returns null when it cannot say anything useful. It is a
 * readability aid, not fingerprinting.
 */
final class DeviceSummary
{
    public static function of(?string $userAgent): ?string
    {
        if (null === $userAgent || '' === trim($userAgent)) {
            return null;
        }

        $ua = $userAgent;

        $browser = match (true) {
            (bool) preg_match('~\bEdg/~', $ua) => 'Edge',
            (bool) preg_match('~\bOPR/|\bOpera~', $ua) => 'Opera',
            (bool) preg_match('~\bFirefox/~', $ua) => 'Firefox',
            (bool) preg_match('~\bChrome/~', $ua) && !preg_match('~\bChromium/~', $ua) => 'Chrome',
            (bool) preg_match('~\bChromium/~', $ua) => 'Chromium',
            (bool) preg_match('~\bSafari/~', $ua) && preg_match('~\bVersion/~', $ua) => 'Safari',
            (bool) preg_match('~\bcurl/~i', $ua) => 'curl',
            (bool) preg_match('~\bwget/~i', $ua) => 'Wget',
            (bool) preg_match('~python-requests|Go-http-client|Java/|okhttp~i', $ua) => 'HTTP client',
            default => null,
        };

        $os = match (true) {
            (bool) preg_match('~Windows NT 10~', $ua) => 'Windows 10/11',
            (bool) preg_match('~Windows~', $ua) => 'Windows',
            (bool) preg_match('~iPhone|iPad|iOS~', $ua) => 'iOS',
            (bool) preg_match('~Mac OS X|Macintosh~', $ua) => 'macOS',
            (bool) preg_match('~Android~', $ua) => 'Android',
            (bool) preg_match('~Linux~', $ua) => 'Linux',
            default => null,
        };

        return match (true) {
            null !== $browser && null !== $os => $browser.' on '.$os,
            null !== $browser => $browser,
            null !== $os => $os,
            default => null,
        };
    }
}
