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

namespace Vtinnovations\ContaoSecuritySuite\Tests\Protection;

use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;
use Vtinnovations\ContaoSecuritySuite\Protection\ClientIpResolver;

final class ClientIpResolverTest extends TestCase
{
    protected function tearDown(): void
    {
        Request::setTrustedProxies([], 0);
    }

    public function testItCanonicalisesIpv4AndIpv6(): void
    {
        self::assertSame('203.0.113.10', ClientIpResolver::canonicalise('203.0.113.10'));
        self::assertSame('2001:db8::1', ClientIpResolver::canonicalise('2001:0DB8:0000:0000:0000:0000:0000:0001'));
        self::assertSame('2001:db8::1', ClientIpResolver::canonicalise('[2001:db8::1]'));
        self::assertSame('fe80::1', ClientIpResolver::canonicalise('fe80::1%eth0'));
    }

    public function testItRejectsNonIpValues(): void
    {
        self::assertNull(ClientIpResolver::canonicalise('not-an-ip'));
        self::assertNull(ClientIpResolver::canonicalise(''));
        self::assertNull(ClientIpResolver::canonicalise(null));
        self::assertNull(ClientIpResolver::canonicalise('203.0.113.10; DROP TABLE'));
    }

    public function testADirectRequestUsesTheSocketAddress(): void
    {
        $resolver = new ClientIpResolver();
        $request = Request::create('/contao/login', 'POST', [], [], [], ['REMOTE_ADDR' => '198.51.100.7']);

        self::assertSame('198.51.100.7', $resolver->resolve($request));
        self::assertSame('198.51.100.7', $resolver->resolveDetails($request)->ip);
        self::assertFalse($resolver->resolveDetails($request)->isTrustedProxy());
    }

    public function testASpoofedForwardedHeaderFromAnUntrustedClientIsIgnored(): void
    {
        // No trusted proxies configured — the X-Forwarded-For a client sent must NOT be believed.
        Request::setTrustedProxies([], 0);

        $resolver = new ClientIpResolver();
        $request = Request::create('/contao/login', 'POST', [], [], [], [
            'REMOTE_ADDR' => '198.51.100.7',
            'HTTP_X_FORWARDED_FOR' => '10.0.0.1, 1.2.3.4',
            'HTTP_FORWARDED' => 'for=9.9.9.9',
        ]);

        self::assertSame('198.51.100.7', $resolver->resolve($request));
    }

    public function testAForwardedHeaderFromAConfiguredTrustedProxyIsHonoured(): void
    {
        Request::setTrustedProxies(['198.51.100.7'], Request::HEADER_X_FORWARDED_FOR);

        $resolver = new ClientIpResolver();
        $request = Request::create('/contao/login', 'POST', [], [], [], [
            'REMOTE_ADDR' => '198.51.100.7',
            'HTTP_X_FORWARDED_FOR' => '203.0.113.55',
        ]);

        self::assertSame('203.0.113.55', $resolver->resolve($request));
        self::assertSame('203.0.113.55', $resolver->resolveDetails($request)->ip);
        self::assertTrue($resolver->resolveDetails($request)->isTrustedProxy());
    }

    public function testTheDiagnosticAndEnforcementValueCannotDisagreeWhenMobileIdentityChanges(): void
    {
        $resolver = new ClientIpResolver();
        $request = Request::create('/', 'GET', [], [], [], ['REMOTE_ADDR' => '2001:db8::42']);
        $details = $resolver->resolveDetails($request);

        self::assertSame('2001:db8::42', $details->ip);
        self::assertSame($details->ip, $resolver->resolve($request));
        self::assertNotSame('42.110.161.156', $details->ip, 'an unrelated IPv4 block must not be treated as an IPv6 match');
    }
}
