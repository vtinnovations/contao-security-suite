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

namespace Vtinnovations\ContaoSecuritySuite\Tests\Integration;

use PHPUnit\Framework\TestCase;

/**
 * Structural guarantees of the remediation surface that no behavioural test can express as well:
 * every state-changing controller checks the request token, the Pro entitlement and a capability
 * before it acts; nothing a bulk run executes can delete, hide or "accept" anything.
 */
final class RemediationGuardTest extends TestCase
{
    private const SRC = __DIR__.'/../../src';

    private function read(string $relative): string
    {
        return (string) file_get_contents(self::SRC.'/'.$relative);
    }

    /** @dataProvider mutatingControllers */
    public function testEveryMutatingControllerChecksTokenEntitlementAndCapabilityBeforeActing(string $controller, string $capability): void
    {
        $source = $this->read('Controller/Backend/'.$controller.'.php');

        self::assertStringContainsString('isTokenValid', $source, $controller.' must re-check the request token itself');
        self::assertStringContainsString('InvalidRequestTokenException', $source);
        self::assertStringContainsString('EntitlementPolicy::REMEDIATION', $source, $controller.' must enforce Pro server-side');
        self::assertStringContainsString($capability, $source, $controller.' must authorise the backend user');

        // the guards run before the first state change
        if ('RemediationController' === $controller) {
            // every public action starts with the shared guard (token + Pro + capability)
            self::assertMatchesRegularExpression('/public function finding\([^)]*\)[^{]*\{\s*\$this->guard\(\$request\);/', $source);
            self::assertMatchesRegularExpression('/public function bulk\([^)]*\)[^{]*\{\s*\$this->guard\(\$request\);/', $source);
            self::assertSame(2, substr_count($source, '$this->guard($request);'));

            return;
        }

        $guardPos = strpos($source, 'isTokenValid');

        foreach (['->quarantine(', '->delete('] as $mutation) {
            self::assertGreaterThan($guardPos, strpos($source, $mutation), $controller.': '.$mutation.' must come after the guards');
        }
    }

    /** @return iterable<string, array{string, string}> */
    public static function mutatingControllers(): iterable
    {
        yield 'RemediationController' => ['RemediationController', 'mayRemediate'];
        yield 'FileActionController' => ['FileActionController', 'mayRemediateFiles'];
    }

    public function testTheFileActionControllerOnlyActsOnPathsTheCurrentScanFlags(): void
    {
        $source = $this->read('Controller/Backend/FileActionController.php');

        self::assertStringContainsString('$this->scanner->reset();', $source);
        self::assertStringContainsString('findingsOfKind(FileFinding::KIND_SENSITIVE)', $source);
        self::assertStringContainsString('FileChange::ADDED', $source, 'an added file can be quarantined, a changed one is never touched');
        self::assertStringNotContainsString('FileChange::CHANGED', $source);
    }

    public function testNoHandlerExecutedByAFixAllRunEverDeletesAFile(): void
    {
        foreach (glob(self::SRC.'/Remediation/Handler/*.php') ?: [] as $file) {
            $source = (string) file_get_contents($file);

            self::assertStringNotContainsString('->files->delete(', $source, basename($file).' must never delete a user file; deletion is an explicit per-file action');

            // the only unlink() a handler may contain removes a file the Suite itself created
            // (its own temp file, or the .env.local it wrote) — never a user file.
            if (!str_ends_with($file, 'AppDebugRemediationHandler.php')) {
                self::assertStringNotContainsString('unlink(', $source, basename($file));
            }
        }
    }

    public function testNothingIsEverRemediatedByHidingTheFinding(): void
    {
        foreach (glob(self::SRC.'/Remediation/Handler/*.php') ?: [] as $file) {
            $source = (string) file_get_contents($file);
            $name = basename($file);

            // a fix must change the underlying condition: never ignore / accept risk / baseline / disable a check
            self::assertStringNotContainsString('accept-risk', $source, $name);
            self::assertStringNotContainsString('acceptRisk', $source, $name);
            self::assertStringNotContainsString('->ignore(', $source, $name);
            self::assertStringNotContainsString('FileBaselineRepository', $source, $name.' must not update the integrity baseline');
            self::assertStringNotContainsString('markRemediated', $source, $name.': only the coordinator resolves, and only after verification');
            self::assertStringNotContainsString('SettingSchema::FILE_INTEGRITY_ENABLED => \'0\'', $source, $name);
        }

        // the coordinator is the single place that resolves a finding
        self::assertSame(1, substr_count($this->read('Remediation/RemediationCoordinator.php'), '->markRemediated('));
    }

    public function testEveryHandlerEitherVerifiesItselfOrIsVerifiedByReRunningTheCheck(): void
    {
        $coordinator = $this->read('Remediation/RemediationCoordinator.php');

        self::assertStringContainsString('verifyFix(', $coordinator);
        self::assertStringContainsString('$this->verifier->verify($finding)', $coordinator);
        self::assertStringContainsString('VerifiesRemediation', $coordinator);

        // the coordinator never marks a finding resolved before verification returned "verified"
        $applyPos = strpos($coordinator, '$handler->apply(');
        $resolvePos = strpos($coordinator, '$this->findings->markRemediated(');
        $verifyPos = strpos($coordinator, '$this->verifyFix(');

        self::assertGreaterThan($applyPos, $verifyPos);
        self::assertGreaterThan($verifyPos, $resolvePos);
    }

    public function testNoUserVisibleEnglishRemediationSentenceIsHardCodedInAHandlerOrGuidanceSource(): void
    {
        foreach ([...glob(self::SRC.'/Remediation/Handler/*.php') ?: [], ...glob(self::SRC.'/Remediation/Guidance/*.php') ?: []] as $file) {
            $source = (string) file_get_contents($file);

            // a preview / eligibility / change string must come from RemediationText, not a literal
            self::assertDoesNotMatchRegularExpression("/(?:currentState|proposedState|whyItHelps|compatibilityImpact|verification):\s*'/", $source, basename($file));
            self::assertDoesNotMatchRegularExpression("/RemediationEligibility::no\('/", $source, basename($file));
            self::assertDoesNotMatchRegularExpression("/RemediationApplication::noop\('/", $source, basename($file));
        }
    }
}
