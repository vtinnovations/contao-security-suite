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
        $pattern = $this->canonicalise($pattern);

        if (null === $ip || null === $pattern) {
            return false;
        }

        if (!$this->isNetwork($pattern)) {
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

    /**
     * Return the canonical representation used for persistence and matching.
     * Network host bits are cleared so equivalent ranges cannot create separate
     * records (203.0.113.10/24 becomes 203.0.113.0/24).
     */
    public function canonicalise(string $value): ?string
    {
        $value = trim($value);

        if (!$this->isValid($value)) {
            return null;
        }

        if (!$this->isNetwork($value)) {
            return ClientIpResolver::canonicalise($value);
        }

        [$address, $prefix] = explode('/', $value, 2);
        $address = ClientIpResolver::canonicalise($address);

        if (null === $address) {
            return null;
        }

        $packed = @inet_pton($address);

        if (false === $packed) {
            return null;
        }

        $prefix = (int) $prefix;
        $bytes = \strlen($packed);
        $fullBytes = intdiv($prefix, 8);
        $remainingBits = $prefix % 8;

        for ($i = $fullBytes + ($remainingBits > 0 ? 1 : 0); $i < $bytes; ++$i) {
            $packed[$i] = "\0";
        }

        if ($remainingBits > 0 && $fullBytes < $bytes) {
            $mask = (0xFF << (8 - $remainingBits)) & 0xFF;
            $packed[$fullBytes] = \chr(\ord($packed[$fullBytes]) & $mask);
        }

        $network = @inet_ntop($packed);

        return false === $network ? null : strtolower($network).'/'.$prefix;
    }

    public function isNetwork(string $value): bool
    {
        return str_contains(trim($value), '/');
    }
}
