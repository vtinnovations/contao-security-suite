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
 * Builds the administrator diagnostic for a request.
 *
 * The enforcement source comes from {@see ClientIpResolver} — the same resolver, and the same
 * {@see ProtectionGate::standingBlockFor()} lookup, the live listeners use — so the screen cannot
 * disagree with enforcement. Forwarding headers are reported as present/absent only; they are never
 * read for their value and never authoritative.
 */
final class ClientIpDiagnostics
{
    public function __construct(
        private readonly ProtectionGate $gate,
        private readonly IpBlockRepository $blocks,
        private readonly ?ClientIpResolver $resolver = null,
    ) {
    }

    public function inspect(Request $request): ClientIpDiagnostic
    {
        $resolution = ($this->resolver ?? new ClientIpResolver())->resolveDetails($request);
        $ip = $resolution->ip;

        $matches = null === $ip ? [] : $this->blocks->matchingBlocks($ip);
        $exactManual = $networkManual = $automatic = false;

        foreach ($matches as $record) {
            if ($record->isManual()) {
                $record->isNetwork() ? $networkManual = true : $exactManual = true;
            } else {
                $automatic = true;
            }
        }

        $standing = $this->gate->standingBlockFor($ip);
        $remote = $request->server->get('REMOTE_ADDR');
        $remote = \is_string($remote) ? ClientIpResolver::canonicalise($remote) : null;
        $headers = $request->headers;
        $status = $this->gate->enforcementStatus();

        return new ClientIpDiagnostic(
            remoteAddr: $remote,
            clientIp: ClientIpResolver::canonicalise($request->getClientIp()),
            clientIps: array_values(array_filter(array_map(
                static fn (string $candidate): ?string => ClientIpResolver::canonicalise($candidate),
                $request->getClientIps(),
            ))),
            enforcementIp: $ip,
            viaTrustedProxy: $resolution->isTrustedProxy(),
            peer: $remote,
            hasForwardedFor: $headers->has('X-Forwarded-For'),
            hasCloudflare: $headers->has('CF-Connecting-IP'),
            hasForwarded: $headers->has('Forwarded'),
            hasRealIp: $headers->has('X-Real-IP'),
            enforcing: $status['enforcing'],
            matchesExactManual: $exactManual,
            matchesManualNetwork: $networkManual,
            matchesAutomatic: $automatic,
            trusted: null !== $ip && $this->gate->isTrusted($ip),
            deny: null !== $standing,
            blockId: $standing?->id,
            blockSource: $standing?->source,
            proxyUnreliable: $this->unreliable($ip, $resolution, $headers->has('X-Forwarded-For') || $headers->has('CF-Connecting-IP') || $headers->has('Forwarded') || $headers->has('X-Real-IP')),
            family: null === $ip ? null : (str_contains($ip, ':') ? 'ipv6' : 'ipv4'),
            licenceState: $status['state'],
            enforcementReason: $status['reason'],
        );
    }

    /**
     * Evidence the visitor address cannot be determined safely: the enforcement source is a
     * private, loopback or reserved address (the proxy/server, not a visitor), or a proxy supplied
     * forwarding headers that Symfony ignores because its address is not a trusted proxy.
     */
    private function unreliable(?string $ip, ClientIpResolution $resolution, bool $forwardingHeaders): bool
    {
        if (null === $ip) {
            return true;
        }

        $public = false !== filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE);

        return !$public || (!$resolution->isTrustedProxy() && $forwardingHeaders);
    }
}
