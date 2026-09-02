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
use Vtinnovations\ContaoSecuritySuite\Csp\CspPolicyValidator;
use Vtinnovations\ContaoSecuritySuite\Csp\CspValidationIssue;

final class CspPolicyValidatorTest extends TestCase
{
    private CspPolicyValidator $validator;

    protected function setUp(): void
    {
        $this->validator = new CspPolicyValidator(new CspParser(new PolicyManager()));
    }

    /**
     * @return list<string>
     */
    private function codes(string $policy, bool $script = false, bool $style = false): array
    {
        return array_map(static fn (CspValidationIssue $i): string => $i->code, $this->validator->validate($policy, $script, $style));
    }

    public function testEmptyPolicyIsBlocking(): void
    {
        $issues = $this->validator->validate('');

        self::assertTrue($this->validator->hasBlocking($issues));
        self::assertSame(CspValidationIssue::EMPTY_POLICY, $issues[0]->code);
    }

    public function testInvalidSyntaxIsBlocking(): void
    {
        $issues = $this->validator->validate('this is not a policy !!!!');

        self::assertTrue($this->validator->hasBlocking($issues));
    }

    public function testCleanPolicyHasNoIssues(): void
    {
        self::assertSame([], $this->codes("default-src 'self'; object-src 'none'"));
    }

    public function testWildcardAndUnsafeEvalAreFlagged(): void
    {
        $codes = $this->codes("default-src 'self'; script-src 'self' 'unsafe-eval'; img-src *");

        self::assertContains(CspValidationIssue::WILDCARD_SOURCE, $codes);
        self::assertContains(CspValidationIssue::UNSAFE_EVAL, $codes);
    }

    public function testUnsafeInlineScriptBlocksUnlessOptedIn(): void
    {
        $blocking = $this->validator->validate("default-src 'self'; script-src 'self' 'unsafe-inline'");
        self::assertTrue($this->validator->hasBlocking($blocking));

        $allowed = $this->validator->validate("default-src 'self'; script-src 'self' 'unsafe-inline'", allowUnsafeInlineScript: true);
        self::assertFalse($this->validator->hasBlocking($allowed));
        self::assertContains(CspValidationIssue::UNSAFE_INLINE_SCRIPT, array_map(static fn ($i) => $i->code, $allowed));
    }

    public function testBroadFrameAndScriptSourcesAreFlagged(): void
    {
        $codes = $this->codes("default-src 'self'; script-src https:; frame-src https:");

        self::assertContains(CspValidationIssue::BROAD_SCRIPT_SRC, $codes);
        self::assertContains(CspValidationIssue::BROAD_FRAME_SRC, $codes);
    }

    public function testMissingDefaultSrcIsAdvisory(): void
    {
        $issues = $this->validator->validate("script-src 'self'");

        self::assertFalse($this->validator->hasBlocking($issues));
        self::assertContains(CspValidationIssue::NO_DEFAULT_SRC, array_map(static fn ($i) => $i->code, $issues));
    }
}
