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
 * The Strict-Transport-Security header the Security Suite itself can send per website root
 * (as a custom header of the root's application-header policy; the response listener only
 * ever emits it on a secure request and only when the response does not already carry one).
 *
 * The recommended value is deliberately moderate: six months, no includeSubDomains, no
 * preload. includeSubDomains and preload are commitments that cannot be undone quickly and
 * can lock visitors out of a subdomain that is not HTTPS-ready, so the Suite never enables
 * them on its own.
 */
final class HstsHeader
{
    public const NAME = 'Strict-Transport-Security';
    public const RECOMMENDED_MAX_AGE = 15552000;

    public static function recommendedValue(): string
    {
        return 'max-age='.self::RECOMMENDED_MAX_AGE;
    }

    /** The configured value, or null when the policy does not send HSTS. */
    public static function valueIn(AppHeaderPolicy $policy): ?string
    {
        foreach ($policy->customHeaders as $name => $value) {
            if (0 === strcasecmp(trim((string) $name), self::NAME) && '' !== trim((string) $value)) {
                return trim((string) $value);
            }
        }

        return null;
    }

    public static function isManaged(HeaderConfigRecord $config): bool
    {
        return $config->managed && null !== self::valueIn($config->policy);
    }

    /**
     * @return array{maxAge: int, includeSubDomains: bool, preload: bool}
     */
    public static function parse(string $value): array
    {
        preg_match('/max-age\s*=\s*"?(\d+)"?/i', $value, $m);

        return [
            'maxAge' => (int) ($m[1] ?? 0),
            'includeSubDomains' => (bool) preg_match('/includeSubDomains/i', $value),
            'preload' => (bool) preg_match('/preload/i', $value),
        ];
    }
}
