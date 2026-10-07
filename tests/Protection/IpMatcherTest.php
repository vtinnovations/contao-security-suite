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
use Vtinnovations\ContaoSecuritySuite\Protection\IpMatcher;

final class IpMatcherTest extends TestCase
{
    private IpMatcher $matcher;

    protected function setUp(): void
    {
        $this->matcher = new IpMatcher();
    }

    public function testExactIpMatch(): void
    {
        self::assertTrue($this->matcher->matches('203.0.113.10', '203.0.113.10'));
        self::assertTrue($this->matcher->matches('2001:db8::1', '2001:0db8::1'));
        self::assertFalse($this->matcher->matches('203.0.113.10', '203.0.113.11'));
    }

    public function testCidrMatch(): void
    {
        self::assertTrue($this->matcher->matches('203.0.113.55', '203.0.113.0/24'));
        self::assertFalse($this->matcher->matches('203.0.114.1', '203.0.113.0/24'));
        self::assertTrue($this->matcher->matches('2001:db8:0:1::5', '2001:db8::/32'));
        self::assertFalse($this->matcher->matches('2001:dead::1', '2001:db8::/32'));
    }

    public function testNothingIsTrustedImplicitly(): void
    {
        // A private / loopback address only matches when it was actually listed.
        self::assertFalse($this->matcher->matchesAny('127.0.0.1', ['203.0.113.0/24']));
        self::assertFalse($this->matcher->matchesAny('10.1.2.3', []));
        self::assertTrue($this->matcher->matchesAny('10.1.2.3', ['10.0.0.0/8']));
    }

    public function testStrictValidation(): void
    {
        self::assertTrue($this->matcher->isValid('192.0.2.10'));
        self::assertTrue($this->matcher->isValid('203.0.113.0/24'));
        self::assertTrue($this->matcher->isValid('2001:db8::/48'));
        self::assertFalse($this->matcher->isValid('192.0.2.10/33'));
        self::assertFalse($this->matcher->isValid('2001:db8::/129'));
        self::assertFalse($this->matcher->isValid('not-an-ip'));
        self::assertFalse($this->matcher->isValid('192.0.2.10/'));
        self::assertFalse($this->matcher->isValid(''));
    }

    public function testNetworkDetection(): void
    {
        self::assertTrue($this->matcher->isNetwork('203.0.113.0/24'));
        self::assertFalse($this->matcher->isNetwork('203.0.113.10'));
    }

    public function testNetworksAreCanonicalisedBeforePersistenceAndMatching(): void
    {
        self::assertSame('203.0.113.0/24', $this->matcher->canonicalise('203.0.113.10/24'));
        self::assertSame('2001:db8:1234::/48', $this->matcher->canonicalise('2001:db8:1234:abcd::/48'));
        self::assertTrue($this->matcher->matches('203.0.113.210', '203.0.113.10/24'));
        self::assertFalse($this->matcher->matches('203.0.114.10', '203.0.113.10/24'));
    }
}
