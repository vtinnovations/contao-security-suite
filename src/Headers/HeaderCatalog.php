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

namespace Vtinnovations\ContaoSecuritySuite\Headers;

/**
 * The security-response-header vocabulary the suite reasons about, and how each
 * header is classified. Classification drives the wording, never a blind
 * "enable everything": some headers are contextual (they can break a site) and
 * some are legacy (kept only for old browsers, not recommended as a primary
 * control).
 */
final class HeaderCatalog
{
    /** Sending this header is broadly recommended for every site. */
    public const RECOMMENDED = 'recommended';

    /** Useful, but only when the site's setup calls for it — enabling it blindly can break things. */
    public const CONTEXTUAL = 'contextual';

    /** Superseded by a better mechanism; kept only for old user agents. */
    public const LEGACY = 'legacy';

    /** Only meaningful when set to a safe value; a wrong value is actively harmful. */
    public const SENSITIVE = 'sensitive';

    /** Configured elsewhere in Contao / the Security Suite, audited here for completeness. */
    public const MANAGED_ELSEWHERE = 'managed_elsewhere';

    /**
     * canonical header name => [classification, short rationale key].
     *
     * @var array<string, array{0: string, 1: string}>
     */
    private const HEADERS = [
        'Strict-Transport-Security' => [self::MANAGED_ELSEWHERE, 'hsts'],
        'Content-Security-Policy' => [self::MANAGED_ELSEWHERE, 'csp'],
        'X-Content-Type-Options' => [self::RECOMMENDED, 'nosniff'],
        'Referrer-Policy' => [self::RECOMMENDED, 'referrer'],
        'Permissions-Policy' => [self::RECOMMENDED, 'permissions'],
        'X-Frame-Options' => [self::LEGACY, 'frameOptions'],
        'Cross-Origin-Opener-Policy' => [self::CONTEXTUAL, 'coop'],
        'Cross-Origin-Resource-Policy' => [self::CONTEXTUAL, 'corp'],
        'Cross-Origin-Embedder-Policy' => [self::CONTEXTUAL, 'coep'],
        'X-XSS-Protection' => [self::LEGACY, 'xss'],
        'Access-Control-Allow-Origin' => [self::SENSITIVE, 'cors'],
        'Access-Control-Allow-Credentials' => [self::SENSITIVE, 'corsCredentials'],
    ];

    /**
     * The powerful browser features the structured Permissions-Policy editor
     * offers. Default policy for each (when a preset applies) is "()" — deny for
     * every origin — which every listed feature can safely take.
     *
     * @var list<string>
     */
    public const PERMISSIONS_POLICY_FEATURES = [
        'accelerometer', 'autoplay', 'camera', 'clipboard-read', 'clipboard-write',
        'display-capture', 'fullscreen', 'geolocation', 'gyroscope', 'magnetometer',
        'microphone', 'midi', 'payment', 'screen-wake-lock', 'usb', 'web-share',
    ];

    /**
     * @return list<string>
     */
    public static function names(): array
    {
        return array_keys(self::HEADERS);
    }

    public static function classify(string $header): string
    {
        return self::HEADERS[self::canonical($header)][0] ?? self::CONTEXTUAL;
    }

    public static function rationaleKey(string $header): string
    {
        return self::HEADERS[self::canonical($header)][1] ?? '';
    }

    public static function isKnown(string $header): bool
    {
        return isset(self::HEADERS[self::canonical($header)]);
    }

    /**
     * Normalises a header name to its canonical mixed-case form (browsers and
     * proxies are case-insensitive; our catalog is not).
     */
    public static function canonical(string $header): string
    {
        $lower = strtolower(trim($header));

        foreach (array_keys(self::HEADERS) as $known) {
            if (strtolower($known) === $lower) {
                return $known;
            }
        }

        return $header;
    }
}
