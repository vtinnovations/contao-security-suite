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

namespace Vtinnovations\ContaoSecuritySuite\Protection;

use Symfony\Component\HttpFoundation\IpUtils;
use Vtinnovations\ContaoSecuritySuite\Settings\SettingDefinition;

/**
 * Exact-IP and CIDR containment, and strict validation of an administrator's
 * trusted-source / manual-network input (#16, #21). Wraps Symfony's
 * {@see IpUtils} so IPv4 and IPv6 behave identically.
 *
 * No range is ever trusted implicitly: private ranges, loopback and link-local
 * are matched exactly like any other value and only when an administrator
 * actually listed them.
 */
final class IpMatcher
{
    /**
     * Whether $ip is exactly $pattern, or is contained in $pattern when it is a
     * CIDR range.
     */
    public function matches(string $ip, string $pattern): bool
    {
        $ip = ClientIpResolver::canonicalise($ip);
        $pattern = trim($pattern);

        if (null === $ip || '' === $pattern) {
            return false;
        }

        if (!str_contains($pattern, '/')) {
            return $ip === ClientIpResolver::canonicalise($pattern);
        }

        try {
            return IpUtils::checkIp($ip, $pattern);
        } catch (\Throwable) {
            return false;
        }
    }

    /**
     * Whether $ip matches any exact IP or CIDR range in the list.
     *
     * @param iterable<string> $patterns
     */
    public function matchesAny(string $ip, iterable $patterns): bool
    {
        foreach ($patterns as $pattern) {
            if ('' !== trim((string) $pattern) && $this->matches($ip, (string) $pattern)) {
                return true;
            }
        }

        return false;
    }

    public function isValid(string $value): bool
    {
        return SettingDefinition::isValidIpOrCidr(trim($value));
    }

    public function isNetwork(string $value): bool
    {
        return str_contains(trim($value), '/');
    }
}
