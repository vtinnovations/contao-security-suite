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
use Vtinnovations\ContaoSecuritySuite\Csp\CspCapabilities;
use Vtinnovations\ContaoSecuritySuite\Csp\CspPolicyBuilder;
use Vtinnovations\ContaoSecuritySuite\Csp\CspPolicyValidator;
use Vtinnovations\ContaoSecuritySuite\Csp\CspPresetRegistry;
use Vtinnovations\ContaoSecuritySuite\Csp\CspRuleParser;
use Vtinnovations\ContaoSecuritySuite\Csp\CspValidationIssue;

/**
 * The "Inline style attributes" compatibility preset:
 *  - `style-src-attr 'unsafe-inline'` where the Contao / Nelmio version supports it;
 *  - `style-src 'unsafe-inline'` fallback where it does not — explicit, advisory, never blocking;
 *  - `script-src` and the stylesheet host list are never touched.
 */
final class CspInlineStyleCompatTest extends TestCase
{
    /**
     * When simulating a *future* Contao with CSP Level 3 support, the installed
     * Nelmio parser still rejects `style-src-attr`, so the parser syntax gate is
     * skipped for those runs — a real supporting Contao would accept it.
     */
    private function builder(CspCapabilities $capabilities, bool $level3 = false): CspPolicyBuilder
    {
        return new CspPolicyBuilder(
            new CspPresetRegistry($capabilities),
            new CspRuleParser($capabilities),
            new CspPolicyValidator($level3 ? null : new CspParser(new PolicyManager()), $capabilities),
        );
    }

    /**
     * @return array<string, list<string>>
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

    public function testStrictStyleSrcWhenTheCompatPresetIsNotSelected(): void
    {
        $result = $this->builder(new CspCapabilities())->build(new CspBuildRequest(
            selectedPresets: [['id' => 'google-fonts', 'options' => []]],
        ));

        $styleSrc = $this->directives($result->headerString)['style-src'];
        self::assertNotContains("'unsafe-inline'", $styleSrc);
        self::assertContains('https://fonts.googleapis.com', $styleSrc);
        self::assertArrayNotHasKey('style-src-attr', $this->directives($result->headerString));
    }

    public function testGeneratesStyleSrcAttrWhenTheContaoVersionSupportsIt(): void
    {
        $result = $this->builder(CspCapabilities::withLevel3Support(), level3: true)->build(new CspBuildRequest(
            selectedPresets: [
                ['id' => 'google-fonts', 'options' => []],
                ['id' => CspPresetRegistry::INLINE_STYLE_ATTRIBUTES, 'options' => []],
            ],
        ));

        $directives = $this->directives($result->headerString);

        self::assertSame(["'unsafe-inline'"], $directives['style-src-attr']);
        // style-src keeps its exact host list, no 'unsafe-inline'.
        self::assertSame(["'self'", 'https://fonts.googleapis.com'], $directives['style-src']);
        self::assertTrue($result->isValid());

        $codes = array_map(static fn (CspValidationIssue $i): string => $i->code, $result->issues);
        self::assertContains(CspValidationIssue::INLINE_STYLE_ATTR, $codes);
        self::assertNotContains(CspValidationIssue::INLINE_STYLE_ATTR_FALLBACK, $codes);
    }

    public function testFallsBackToStyleSrcUnsafeInlineWhenStyleSrcAttrIsUnsupported(): void
    {
        $result = $this->builder(new CspCapabilities())->build(new CspBuildRequest(
            selectedPresets: [
                ['id' => 'google-fonts', 'options' => []],
                ['id' => CspPresetRegistry::INLINE_STYLE_ATTRIBUTES, 'options' => []],
            ],
        ));

        $directives = $this->directives($result->headerString);

        self::assertArrayNotHasKey('style-src-attr', $directives);
        self::assertContains("'unsafe-inline'", $directives['style-src']);
        self::assertContains('https://fonts.googleapis.com', $directives['style-src'], 'the stylesheet host list is preserved');

        self::assertTrue($result->isValid(), 'the explicit compat fallback is advisory, not blocking');
        $codes = array_map(static fn (CspValidationIssue $i): string => $i->code, $result->issues);
        self::assertContains(CspValidationIssue::INLINE_STYLE_ATTR_FALLBACK, $codes);
    }

    public function testScriptSrcIsNeverWeakenedByTheCompatPreset(): void
    {
        foreach ([new CspCapabilities(), CspCapabilities::withLevel3Support()] as $capabilities) {
            $result = $this->builder($capabilities)->build(new CspBuildRequest(
                selectedPresets: [
                    ['id' => 'google-analytics', 'options' => []],
                    ['id' => CspPresetRegistry::INLINE_STYLE_ATTRIBUTES, 'options' => []],
                ],
            ));

            $directives = $this->directives($result->headerString);
            self::assertNotContains("'unsafe-inline'", $directives['script-src'] ?? []);
            self::assertNotContains("'unsafe-inline'", $directives['default-src'] ?? []);
            self::assertArrayNotHasKey('script-src-attr', $directives);
            self::assertArrayNotHasKey('script-src-elem', $directives);
        }
    }

    public function testCustomStyleSrcAttrRuleMergesWithoutDuplicationWhenSupported(): void
    {
        $result = $this->builder(CspCapabilities::withLevel3Support(), level3: true)->build(new CspBuildRequest(
            selectedPresets: [['id' => CspPresetRegistry::INLINE_STYLE_ATTRIBUTES, 'options' => []]],
            customRules: "style-src-attr 'unsafe-hashes'",
        ));

        self::assertSame(1, substr_count($result->headerString, 'style-src-attr '), 'exactly one style-src-attr directive');
        $attr = $this->directives($result->headerString)['style-src-attr'];
        self::assertContains("'unsafe-inline'", $attr);
        self::assertContains("'unsafe-hashes'", $attr);
        self::assertCount(2, $attr, 'sources deduplicated');
    }

    public function testCustomStyleSrcAttrRuleIsRejectedWhenUnsupported(): void
    {
        $result = $this->builder(new CspCapabilities())->build(new CspBuildRequest(
            customRules: "style-src-attr 'unsafe-inline'",
        ));

        self::assertFalse($result->isValid());
        self::assertContains('directiveUnsupported:style-src-attr', $result->customErrors);
    }

    public function testSelectAllIncludesTheCompatPresetAndStaysValid(): void
    {
        $registry = new CspPresetRegistry(new CspCapabilities());
        self::assertContains(CspPresetRegistry::INLINE_STYLE_ATTRIBUTES, $registry->ids());

        $all = array_map(static fn (string $id): array => ['id' => $id, 'options' => []], $registry->ids());
        $result = $this->builder(new CspCapabilities())->build(new CspBuildRequest(selectedPresets: $all));

        self::assertTrue($result->isValid());
        // no bare wildcard, and script-src never gains 'unsafe-inline'
        self::assertDoesNotMatchRegularExpression('/(^|[ ;])\*([ ;]|$)/', $result->headerString);
        self::assertNotContains("'unsafe-inline'", $this->directives($result->headerString)['script-src'] ?? []);
    }

    public function testValidatorBlocksStyleUnsafeInlineWithoutAnExplicitReason(): void
    {
        $validator = new CspPolicyValidator(new CspParser(new PolicyManager()), new CspCapabilities());

        // No compat preset, no legacy opt-in -> blocking.
        $bare = $validator->validate("default-src 'self'; style-src 'self' 'unsafe-inline'");
        self::assertTrue($validator->hasBlocking($bare));

        // Compat preset active -> advisory only.
        $compat = $validator->validate("default-src 'self'; style-src 'self' 'unsafe-inline'", inlineStyleAttrCompat: true);
        self::assertFalse($validator->hasBlocking($compat));
        self::assertSame(CspValidationIssue::INLINE_STYLE_ATTR_FALLBACK, $compat[0]->code);

        // Legacy advanced opt-in -> advisory only, different code/severity.
        $legacy = $validator->validate("default-src 'self'; style-src 'self' 'unsafe-inline'", allowUnsafeInlineStyle: true);
        self::assertFalse($validator->hasBlocking($legacy));
        self::assertSame(CspValidationIssue::UNSAFE_INLINE_STYLE, $legacy[0]->code);
    }

    public function testExistingConfigWithTheCompatPresetLoadsAndRebuilds(): void
    {
        $request = new CspBuildRequest(selectedPresets: [
            ['id' => 'google-fonts', 'options' => []],
            ['id' => CspPresetRegistry::INLINE_STYLE_ATTRIBUTES, 'options' => []],
        ]);

        $first = $this->builder(new CspCapabilities())->build($request)->headerString;
        $second = $this->builder(new CspCapabilities())->build($request)->headerString;

        self::assertSame($first, $second, 'deterministic');
        self::assertStringContainsString("style-src 'self' 'unsafe-inline' https://fonts.googleapis.com", $first);
    }
}
