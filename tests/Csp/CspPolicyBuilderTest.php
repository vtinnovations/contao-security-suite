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

use Contao\CoreBundle\Csp\CspParser;
use Nelmio\SecurityBundle\ContentSecurityPolicy\PolicyManager;
use PHPUnit\Framework\TestCase;
use Vtinnovations\ContaoSecuritySuite\Csp\CspBuildRequest;
use Vtinnovations\ContaoSecuritySuite\Csp\CspPolicyBuilder;
use Vtinnovations\ContaoSecuritySuite\Csp\CspPolicyValidator;
use Vtinnovations\ContaoSecuritySuite\Csp\CspPresetRegistry;
use Vtinnovations\ContaoSecuritySuite\Csp\CspRuleParser;
use Vtinnovations\ContaoSecuritySuite\Csp\CspValidationIssue;

final class CspPolicyBuilderTest extends TestCase
{
    private CspPolicyBuilder $builder;
    private CspPresetRegistry $registry;

    protected function setUp(): void
    {
        $this->registry = new CspPresetRegistry();
        $this->builder = new CspPolicyBuilder(
            $this->registry,
            new CspRuleParser(),
            new CspPolicyValidator(new CspParser(new PolicyManager())),
        );
    }

    /**
     * @return array<string, list<string>> directive => sources
     */
    private function directives(string $header): array
    {
        $out = [];

        foreach (array_filter(array_map('trim', explode(';', $header))) as $part) {
            $tokens = preg_split('/\s+/', $part);
            $out[array_shift($tokens)] = $tokens;
        }

        return $out;
    }

    public function testBaselineOnlyProducesTheSecureDefault(): void
    {
        $result = $this->builder->build(new CspBuildRequest());

        self::assertTrue($result->isValid());
        self::assertSame(
            "default-src 'self'; object-src 'none'; frame-ancestors 'self'; base-uri 'self'",
            $result->headerString,
        );
    }

    public function testTwoPresetsRequiringTheSameDirectiveHaveTheirSourcesMerged(): void
    {
        $result = $this->builder->build(new CspBuildRequest(selectedPresets: [
            ['id' => 'youtube', 'options' => []],
            ['id' => 'vimeo', 'options' => []],
        ]));

        $frameSrc = $this->directives($result->headerString)['frame-src'];

        self::assertContains("'self'", $frameSrc);
        self::assertContains('https://www.youtube.com', $frameSrc);
        self::assertContains('https://www.youtube-nocookie.com', $frameSrc);
        self::assertContains('https://player.vimeo.com', $frameSrc);
        // exactly one frame-src directive
        self::assertSame(1, substr_count($result->headerString, 'frame-src '));
    }

    public function testSourcesAreDeduplicatedAndDeterministicallyOrdered(): void
    {
        $request = new CspBuildRequest(
            selectedPresets: [['id' => 'youtube', 'options' => []]],
            customRules: 'frame-src https://www.youtube.com https://a.example.com; frame-src https://b.example.com',
        );

        $first = $this->builder->build($request)->headerString;
        $second = $this->builder->build($request)->headerString;

        self::assertSame($first, $second, 'output must be deterministic');
        self::assertSame(1, substr_count($first, 'https://www.youtube.com'), 'no duplicate source');
    }

    public function testKeywordsAreQuotedAndNoneStaysExclusive(): void
    {
        $result = $this->builder->build(new CspBuildRequest(customRules: 'script-src self none; connect-src self'));

        $directives = $this->directives($result->headerString);
        self::assertSame(["'none'"], $directives['script-src']);
        self::assertContains("'self'", $directives['connect-src']);
    }

    public function testEverySourceListDirectiveKeepsTheSelfFallback(): void
    {
        $result = $this->builder->build(new CspBuildRequest(customRules: 'img-src https://cdn.example.com'));

        self::assertSame("'self'", $this->directives($result->headerString)['img-src'][0]);
    }

    public function testInvalidCustomDirectiveBlocksTheBuild(): void
    {
        $result = $this->builder->build(new CspBuildRequest(customRules: 'totally-invalid-src https://x.com'));

        self::assertFalse($result->isValid());
        self::assertNotEmpty($result->customErrors);
    }

    public function testReportingDirectivesInCustomRulesAreRejected(): void
    {
        $result = $this->builder->build(new CspBuildRequest(customRules: 'report-uri /csp; report-to csp-group'));

        self::assertFalse($result->isValid());
        self::assertStringNotContainsString('report-uri', $result->headerString);
        self::assertStringNotContainsString('report-to', $result->headerString);
    }

    public function testSelectingEveryPresetNeverProducesABareWildcard(): void
    {
        $all = array_map(static fn (string $id): array => ['id' => $id, 'options' => []], $this->registry->ids());

        $result = $this->builder->build(new CspBuildRequest(selectedPresets: $all));

        self::assertDoesNotMatchRegularExpression('/(^|[ ;])\*([ ;]|$)/', $result->headerString, 'no bare * source');
        self::assertTrue($result->isValid());
        // The one preset that needs input contributed nothing and is reported.
        self::assertContains('matomo', $result->presetsNeedingInput);
    }

    public function testUnsafeInlineScriptBlocksWithoutTheOptIn(): void
    {
        $without = $this->builder->build(new CspBuildRequest(customRules: "script-src 'unsafe-inline'"));
        self::assertFalse($without->isValid());

        $with = $this->builder->build(new CspBuildRequest(customRules: "script-src 'unsafe-inline'", allowUnsafeInlineScript: true));
        self::assertTrue($with->isValid());
        self::assertNotEmpty($with->warnings());
    }

    public function testWildcardSourceIsFlaggedButNotBlocking(): void
    {
        $result = $this->builder->build(new CspBuildRequest(customRules: 'img-src *'));

        self::assertTrue($result->isValid());
        $codes = array_map(static fn (CspValidationIssue $i): string => $i->code, $result->issues);
        self::assertContains(CspValidationIssue::WILDCARD_SOURCE, $codes);
    }

    public function testPreservedPolicyIsFoldedIn(): void
    {
        $result = $this->builder->build(new CspBuildRequest(
            preservedPolicy: "default-src 'self'; connect-src 'self' https://legacy-api.example.com",
        ));

        self::assertStringContainsString('https://legacy-api.example.com', $result->headerString);
    }

    public function testTheOutputIsAlwaysAcceptedByContaosParser(): void
    {
        $parser = new CspParser(new PolicyManager());

        foreach ([
            new CspBuildRequest(),
            new CspBuildRequest(selectedPresets: [['id' => 'google-fonts', 'options' => []], ['id' => 'google-analytics', 'options' => []]]),
            new CspBuildRequest(customRules: "connect-src 'self' wss://live.example.com; media-src https://media.example.com"),
        ] as $request) {
            $header = $this->builder->build($request)->headerString;
            $parser->parseHeader($header);
            $this->addToAssertionCount(1);
        }
    }
}
