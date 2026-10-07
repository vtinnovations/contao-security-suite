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
use Vtinnovations\ContaoSecuritySuite\Protection\ManualBlockInputParser;

/** IPv4 trailing wildcards are only a notation: they become CIDR before storage and matching. */
final class ManualBlockWildcardTest extends TestCase
{
    private function parse(string $raw): \Vtinnovations\ContaoSecuritySuite\Protection\ManualBlockInputResult
    {
        return (new ManualBlockInputParser(new IpMatcher()))->parse($raw);
    }

    /** @return iterable<string, array{string, string}> */
    public static function normalised(): iterable
    {
        yield '/24' => ['42.110.161.*', '42.110.161.0/24'];
        yield '/16' => ['42.110.*.*', '42.110.0.0/16'];
        yield '/8' => ['42.*.*.*', '42.0.0.0/8'];
        yield 'whitespace' => ['  203.0.113.*  ', '203.0.113.0/24'];
    }

    /** @dataProvider normalised */
    public function testWildcardsNormaliseToCanonicalCidr(string $input, string $cidr): void
    {
        $result = $this->parse($input);

        self::assertSame([$cidr], $result->targets);
        self::assertSame([], $result->invalidLines);
    }

    /** @return iterable<string, array{string, string}> */
    public static function rejected(): iterable
    {
        yield 'star in the middle' => ['42.*.161.*', 'wildcard_pattern'];
        yield 'star then number' => ['42.110.*.5', 'wildcard_pattern'];
        yield 'whole internet' => ['*.*.*.*', 'wildcard_global'];
        yield 'too few octets' => ['42.110.*', 'wildcard_pattern'];
        yield 'partial octet' => ['42.11*.1.*', 'wildcard_pattern'];
        yield 'octet out of range' => ['300.1.1.*', 'wildcard_pattern'];
        yield 'ipv6 star' => ['2001:db8::*', 'wildcard_pattern'];
        yield 'leading zero' => ['042.110.161.*', 'wildcard_pattern'];
    }

    /** @dataProvider rejected */
    public function testAmbiguousWildcardsAreRejectedWithAReason(string $input, string $reason): void
    {
        $result = $this->parse($input);

        self::assertSame([], $result->targets);
        self::assertCount(1, $result->invalidLines);
        self::assertSame($reason, $result->invalidLines[0]['reason']);
    }

    public function testTheCanonicalCidrMatchesTheRightHostsOnly(): void
    {
        $matcher = new IpMatcher();
        $slash24 = $this->parse('42.110.161.*')->targets[0];

        foreach (['42.110.161.1', '42.110.161.156', '42.110.161.254'] as $inside) {
            self::assertTrue($matcher->matches($inside, $slash24), $inside);
        }
        foreach (['42.110.160.156', '42.110.162.1', '2409:4081::1'] as $outside) {
            self::assertFalse($matcher->matches($outside, $slash24), $outside);
        }

        self::assertTrue($matcher->matches('42.110.7.7', $this->parse('42.110.*.*')->targets[0]));
        self::assertFalse($matcher->matches('42.111.0.1', $this->parse('42.110.*.*')->targets[0]));
        self::assertTrue($matcher->matches('42.200.1.1', $this->parse('42.*.*.*')->targets[0]));
        self::assertFalse($matcher->matches('43.0.0.1', $this->parse('42.*.*.*')->targets[0]));
    }

    public function testSelfBlockDetectionSeesWildcardsAfterNormalisation(): void
    {
        $matcher = new IpMatcher();

        foreach (['42.110.161.*', '42.110.*.*', '42.*.*.*'] as $entry) {
            $target = $this->parse($entry)->targets[0];
            self::assertTrue($matcher->matches('42.110.161.156', $target), $entry.' must trigger the self-block warning');
        }
    }

    public function testMixedMultilineInputIsValidatedAsAWhole(): void
    {
        $ok = $this->parse("42.110.161.*\n203.0.113.27\n203.0.113.0/24\n2001:db8::10\n2001:db8::/48\n42.110.*.*\n42.110.161.*");

        self::assertSame([], $ok->invalidLines);
        self::assertSame(['42.110.161.0/24', '203.0.113.27', '203.0.113.0/24', '2001:db8::10', '2001:db8::/48', '42.110.0.0/16'], $ok->targets);
        self::assertSame(1, $ok->duplicateCount);

        $bad = $this->parse("42.110.161.*\n42.*.161.*\n203.0.113.27");
        self::assertCount(1, $bad->invalidLines);
        self::assertSame(2, $bad->invalidLines[0]['number']);
    }

    public function testIpv6RangesStillUseCidrOnly(): void
    {
        self::assertSame(['2001:db8::/48'], $this->parse('2001:db8::/48')->targets);
        self::assertSame(['2001:db8:1234::/64'], $this->parse('2001:db8:1234::/64')->targets);
    }
}
