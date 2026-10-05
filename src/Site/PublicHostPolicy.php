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

namespace Vtinnovations\ContaoSecuritySuite\Site;

/** Validates configured website hostnames before any outbound site probe. */
final class PublicHostPolicy
{
    public function normalize(string $value): ?string
    {
        $value = trim($value);

        if ('' === $value || preg_match('/[\x00-\x20\\\\]/', $value)) {
            return null;
        }

        // A Contao root stores a hostname, not a URL. Reject userinfo, ports and
        // paths instead of allowing a crafted value to alter the probe target.
        if (preg_match('~^[a-z][a-z0-9+.-]*://~i', $value) || false !== strpos($value, '@') || false !== strpos($value, ':')) {
            return null;
        }

        $host = strtolower(rtrim($value, '.'));

        if (function_exists('idn_to_ascii') && preg_match('/[^\x20-\x7e]/', $host)) {
            $ascii = idn_to_ascii($host, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46);
            if (!is_string($ascii) || '' === $ascii) {
                return null;
            }
            $host = strtolower($ascii);
        }

        if ('' === $host || false !== filter_var($host, FILTER_VALIDATE_IP) || !filter_var($host, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME) || !str_contains($host, '.')) {
            return null;
        }

        return $host;
    }

    public function isLocal(string $host): bool
    {
        $host = strtolower(rtrim(trim($host), '.'));

        foreach (['localhost', '.local', '.test', '.localhost', '.internal', '.example', '.invalid'] as $suffix) {
            if ($host === $suffix || str_ends_with($host, $suffix)) {
                return true;
            }
        }

        return false;
    }
}
