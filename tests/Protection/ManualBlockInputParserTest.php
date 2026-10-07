<?php

declare(strict_types=1);

namespace Vtinnovations\ContaoSecuritySuite\Tests\Protection;

use PHPUnit\Framework\TestCase;
use Vtinnovations\ContaoSecuritySuite\Protection\IpMatcher;
use Vtinnovations\ContaoSecuritySuite\Protection\ManualBlockInputParser;

final class ManualBlockInputParserTest extends TestCase
{
    private ManualBlockInputParser $parser;

    protected function setUp(): void
    {
        $this->parser = new ManualBlockInputParser(new IpMatcher());
    }

    public function testMixedMultilineInputIsCanonicalisedAndBlankLinesIgnored(): void
    {
        $result = $this->parser->parse(" 42.105.192.210\n\n2001:0DB8::10 \n203.0.113.10/24\n2001:db8:1234::/48\n");

        self::assertSame([
            '42.105.192.210',
            '2001:db8::10',
            '203.0.113.0/24',
            '2001:db8:1234::/48',
        ], $result->targets);
        self::assertSame([], $result->invalidLines);
    }

    public function testDuplicateEntriesAreReturnedOnce(): void
    {
        $result = $this->parser->parse("42.105.192.210\n42.105.192.210\n203.0.113.10/24\n203.0.113.0/24");

        self::assertSame(['42.105.192.210', '203.0.113.0/24'], $result->targets);
        self::assertSame(2, $result->duplicateCount);
        self::assertTrue($result->isValid());
    }

    public function testEveryMalformedLineIsReportedWithoutDroppingValidLines(): void
    {
        $result = $this->parser->parse("203.0.113.10\n999.10.10.10\nhello\n2001:db8::/200");

        self::assertSame(['203.0.113.10'], $result->targets);
        self::assertSame([
            ['number' => 2, 'value' => '999.10.10.10'],
            ['number' => 3, 'value' => 'hello'],
            ['number' => 4, 'value' => '2001:db8::/200'],
        ], $result->invalidLines);
        self::assertFalse($result->isValid(), 'the controller must not partially apply a submission with invalid lines');
    }

    public function testAllSupportedFamiliesAndPrefixBoundariesAreAccepted(): void
    {
        $result = $this->parser->parse("0.0.0.0/0\n203.0.113.10/32\n::/0\n2001:db8::10/128");

        self::assertSame(['0.0.0.0/0', '203.0.113.10/32', '::/0', '2001:db8::10/128'], $result->targets);
        self::assertTrue($result->isValid());
    }
}
