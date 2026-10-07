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

use Symfony\Component\HttpFoundation\Request;

/**
 * The single, safe source-IP resolution for the whole protection layer (#5).
 *
 * It delegates to {@see Request::getClientIp()}, which honours the trusted-proxy
 * configuration that Contao / Symfony has already applied
 * ({@see Request::setTrustedProxies()}): when the request did NOT arrive through
 * a configured trusted proxy, a forwarded header from the client is ignored and
 * the real socket address (`REMOTE_ADDR`) is used. This class never reads
 * `X-Forwarded-For` or `Forwarded` itself.
 *
 * The result is canonicalised (lower-case, compressed IPv6) so the same host is
 * always stored and matched identically.
 */
final class ClientIpResolver
{
    public function resolve(Request $request): ?string
    {
        return $this->resolveDetails($request)->ip;
    }

    /** Resolve the source and describe only Symfony's trusted-proxy decision. */
    public function resolveDetails(Request $request): ClientIpResolution
    {
        return new ClientIpResolution(
            self::canonicalise($request->getClientIp()),
            $request->isFromTrustedProxy() ? ClientIpResolution::TRUSTED_PROXY : ClientIpResolution::DIRECT,
        );
    }

    /**
     * Lower-case, zero-compressed canonical form of an IPv4 / IPv6 address, or
     * null when the value is not a valid IP.
     */
    public static function canonicalise(?string $ip): ?string
    {
        if (null === $ip) {
            return null;
        }

        $ip = trim($ip);

        // Strip an IPv6 zone id (fe80::1%eth0) and surrounding brackets.
        $ip = preg_replace('/%.*$/', '', trim($ip, '[]')) ?? $ip;

        $packed = @inet_pton($ip);

        if (false === $packed) {
            return false !== filter_var($ip, FILTER_VALIDATE_IP) ? strtolower($ip) : null;
        }

        $canonical = @inet_ntop($packed);

        return false === $canonical ? null : strtolower($canonical);
    }
}
