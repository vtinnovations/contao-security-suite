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

namespace Vtinnovations\ContaoSecuritySuite\Tests\Csp;

use PHPUnit\Framework\TestCase;
use Vtinnovations\ContaoSecuritySuite\Csp\CspRuleParser;

final class CspRuleParserTest extends TestCase
{
    private CspRuleParser $parser;

    protected function setUp(): void
    {
        $this->parser = new CspRuleParser();
    }

    public function testEmptyInputIsValidAndEmpty(): void
    {
        $result = $this->parser->parse('   ');

        self::assertTrue($result->isValid());
        self::assertTrue($result->directiveSet->isEmpty());
    }

    public function testParsesMultilineAndSemicolonSeparatedDirectives(): void
    {
        $result = $this->parser->parse("connect-src https://api.example.com;\nframe-src https://widgets.example.org https://embed.example.net");

        self::assertTrue($result->isValid());
        self::assertContains('https://api.example.com', $result->directiveSet->sourcesFor('connect-src'));
        self::assertContains('https://widgets.example.org', $result->directiveSet->sourcesFor('frame-src'));
        self::assertContains('https://embed.example.net', $result->directiveSet->sourcesFor('frame-src'));
    }

    public function testUnknownDirectiveIsRejected(): void
    {
        $result = $this->parser->parse('made-up-src https://x.com');

        self::assertFalse($result->isValid());
        self::assertcontains('directiveUnknown:made-up-src', $result->errors);
    }

    public function testReportingDirectivesAreForbidden(): void
    {
        $result = $this->parser->parse('report-uri /csp-endpoint');

        self::assertFalse($result->isValid());
        self::assertContains('directiveForbidden:report-uri', $result->errors);
    }

    public function testMalformedSourceIsRejected(): void
    {
        $result = $this->parser->parse('script-src (((( not a source ))))');

        self::assertFalse($result->isValid());
    }

    public function testDirectiveWithNoSourcesIsRejected(): void
    {
        $result = $this->parser->parse('connect-src');

        self::assertFalse($result->isValid());
        self::assertContains('directiveEmpty:connect-src', $result->errors);
    }

    public function testFlagDirectiveIsAcceptedWithoutSources(): void
    {
        $result = $this->parser->parse('upgrade-insecure-requests');

        self::assertTrue($result->isValid());
        self::assertContains('upgrade-insecure-requests', $result->directiveSet->directives());
    }

    public function testBareKeywordsAreNormalisedToQuotedForm(): void
    {
        $result = $this->parser->parse('default-src self');

        self::assertSame(["'self'"], $result->directiveSet->sourcesFor('default-src'));
    }
}
