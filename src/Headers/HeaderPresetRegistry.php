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
 * The application-header presets. There is no one-click "maximum security"
 * preset: `recommended` is safe for virtually every site, `strict` adds
 * cross-origin isolation that can break embeds and is opt-in, and `custom`
 * leaves every value under the administrator's control. Each preset can list
 * exactly what it changes.
 */
final class HeaderPresetRegistry
{
    public const RECOMMENDED = 'recommended';
    public const STRICT = 'strict';
    public const CUSTOM = 'custom';

    /**
     * @return list<string>
     */
    public function ids(): array
    {
        return [self::RECOMMENDED, self::STRICT, self::CUSTOM];
    }

    public function isPreset(string $id): bool
    {
        return \in_array($id, [self::RECOMMENDED, self::STRICT], true);
    }

    /**
     * The concrete policy a preset produces. `custom` returns the supplied
     * policy unchanged.
     */
    public function apply(string $id, AppHeaderPolicy $current): AppHeaderPolicy
    {
        return match ($id) {
            self::RECOMMENDED => new AppHeaderPolicy(
                contentTypeOptions: true,
                referrerPolicy: 'strict-origin-when-cross-origin',
                frameOptions: 'SAMEORIGIN',
                permissionsPolicy: $this->denyFeatures(['camera', 'microphone', 'geolocation', 'payment', 'usb']),
                crossOriginOpenerPolicy: null,
                crossOriginResourcePolicy: null,
                crossOriginEmbedderPolicy: null,
                customHeaders: $current->customHeaders,
            ),
            self::STRICT => new AppHeaderPolicy(
                contentTypeOptions: true,
                referrerPolicy: 'strict-origin',
                frameOptions: 'DENY',
                permissionsPolicy: $this->denyFeatures(HeaderCatalog::PERMISSIONS_POLICY_FEATURES),
                crossOriginOpenerPolicy: 'same-origin',
                crossOriginResourcePolicy: 'same-origin',
                crossOriginEmbedderPolicy: null,
                customHeaders: $current->customHeaders,
            ),
            default => $current,
        };
    }

    /**
     * Human-readable list of what a preset changes, for the "every preset shows
     * what it changes" requirement.
     *
     * @return list<string>
     */
    public function changes(string $id): array
    {
        return match ($id) {
            self::RECOMMENDED => [
                'X-Content-Type-Options: nosniff',
                'Referrer-Policy: strict-origin-when-cross-origin',
                'X-Frame-Options: SAMEORIGIN (clickjacking fallback; prefer a CSP frame-ancestors directive)',
                'Permissions-Policy: denies camera, microphone, geolocation, payment and usb for all origins',
            ],
            self::STRICT => [
                'Everything in Recommended, plus:',
                'Referrer-Policy: strict-origin (no path or query, even same-origin)',
                'X-Frame-Options: DENY (no framing at all)',
                'Permissions-Policy: denies every powerful feature for all origins',
                'Cross-Origin-Opener-Policy: same-origin and Cross-Origin-Resource-Policy: same-origin — isolates the browsing context; can break window.open() integrations and cross-origin embeds',
            ],
            default => ['Nothing is changed automatically — every header value stays as you set it below.'],
        };
    }

    /**
     * @param list<string> $features
     *
     * @return array<string, string>
     */
    private function denyFeatures(array $features): array
    {
        $policy = [];

        foreach ($features as $feature) {
            $policy[$feature] = '()';
        }

        return $policy;
    }
}
