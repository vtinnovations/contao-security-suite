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
 * The remediation UX contract (#7, #8, #10, #21, #31): the custom confirmation dialog, no
 * browser-native confirm(), the shared modal wiring, and complete EN/DE translations.
 */
final class RemediationUxTest extends TestCase
{
    private const ROOT = __DIR__.'/../..';

    private function file(string $relative): string
    {
        return (string) file_get_contents(self::ROOT.'/'.$relative);
    }

    public function testTheSuiteScriptNeverUsesBrowserNativeConfirm(): void
    {
        $js = $this->file('public/js/security-suite.js');

        self::assertStringNotContainsString('window.confirm(', $js);
        self::assertStringNotContainsString('confirm(el.', $js);
        self::assertDoesNotMatchRegularExpression('/[^.\w]confirm\s*\(/', preg_replace('/\/\*.*?\*\//s', '', $js) ?? $js);
    }

    public function testTheScriptWiresTheCustomDialogAndTheFixAllFlow(): void
    {
        $js = $this->file('public/js/security-suite.js');

        self::assertStringContainsString('showModal', $js);
        self::assertStringContainsString('data-secsuite-dialog', $js);
        self::assertStringContainsString('data-secsuite-fixall', $js);
        self::assertStringContainsString('enhanceFixAll', $js);
        // Focus is restored to the trigger, and Esc/backdrop come from <dialog>.
        self::assertStringContainsString('lastTrigger', $js);
        // Double-submit guard (#29).
        self::assertStringContainsString('guardDoubleSubmit', $js);
    }

    public function testTheDialogPartialIsAccessibleAndRenderedInTheShell(): void
    {
        $dialog = $this->file('contao/templates/security_suite/_confirm_dialog.html.twig');

        self::assertStringContainsString('<dialog', $dialog);
        self::assertStringContainsString('aria-labelledby', $dialog);
        self::assertStringContainsString('aria-describedby', $dialog);
        self::assertStringContainsString('data-secsuite-i18n', $dialog);

        $shell = $this->file('contao/templates/security_suite/_shell.html.twig');
        self::assertStringContainsString('_confirm_dialog.html.twig', $shell);
    }

    public function testTheDialogNeverRendersAnEmptyWarningOrList(): void
    {
        // The CSS makes [hidden] win inside the dialog, so a toggled-off callout / list
        // is genuinely removed rather than left as an icon-only box (#2, #20).
        $css = $this->file('public/css/security-suite.css');
        self::assertMatchesRegularExpression('/\.secsuite-dialog\s+\[hidden\]\s*\{\s*display:\s*none\s*!important/', $css);

        // The script only shows the warning when there is trimmed, non-empty text.
        $js = $this->file('public/js/security-suite.js');
        self::assertStringContainsString("warnText === ''", $js);
        self::assertStringContainsString('.trim()', $js);
    }

    public function testTheGlobalFixAllDialogAlwaysCarriesAMeaningfulWarning(): void
    {
        foreach (['be_security_suite_dashboard', 'be_security_suite_issues'] as $tpl) {
            $src = $this->file('contao/templates/'.$tpl.'.html.twig');
            self::assertStringContainsString('labels.remediation.dialog.globalWarning', $src, $tpl);
        }

        $en = $this->dig($this->lang('en'), 'MSC.securitySuite.remediation.dialog');
        $de = $this->dig($this->lang('de'), 'MSC.securitySuite.remediation.dialog');
        self::assertNotSame('', trim((string) $en['globalWarning']));
        self::assertNotSame('', trim((string) $de['globalWarning']));
        self::assertStringNotContainsString('verified', (string) $de['globalWarning'], 'the German warning must be German');
    }

    public function testSensitiveFileExposureIsNowAutomaticallyRemediable(): void
    {
        $catalog = $this->file('src/Remediation/RemediationCatalog.php');
        self::assertMatchesRegularExpression(
            "/'files\\.sensitive_exposure'\\s*=>\\s*\\[RemediationClass::AutoConfirm/",
            $catalog,
        );

        $handler = $this->file('src/Remediation/Handler/SensitiveFileRemediationHandler.php');
        self::assertStringContainsString("'files.sensitive_exposure' === \$finding->checkKey", $handler);
        self::assertStringContainsString('quarantine', $handler);
        self::assertStringNotContainsString('->delete(', $handler, 'the bulk handler must never delete a file (#7)');
    }

    public function testTheFileActionRouteIsPostOnlyAndGuarded(): void
    {
        $routes = $this->file('src/Resources/config/routes.yaml');
        self::assertStringContainsString('contao_security_suite_file_action', $routes);
        self::assertMatchesRegularExpression('/file_action.*?methods:\s*\[POST\]/s', $routes);
        self::assertStringContainsString("action: 'quarantine|delete'", $routes);

        $ctrl = $this->file('src/Controller/Backend/FileActionController.php');
        self::assertStringContainsString('EntitlementPolicy::REMEDIATION', $ctrl);
        self::assertStringContainsString('isTokenValid', $ctrl);
        self::assertStringContainsString('isRemediable', $ctrl);
        self::assertStringContainsString('findingsOfKind(FileFinding::KIND_SENSITIVE)', $ctrl);
    }

    public function testTheFilesScreenExposesPerFileRemediationActions(): void
    {
        $tpl = $this->file('contao/templates/be_security_suite_files.html.twig');

        self::assertStringContainsString("path('contao_security_suite_file_action', {action: 'quarantine'})", $tpl);
        self::assertStringContainsString("path('contao_security_suite_file_action', {action: 'delete'})", $tpl);
        self::assertStringContainsString('data-secsuite-confirm', $tpl, 'delete uses the custom dialog, not confirm()');
        self::assertStringContainsString('colAction', $tpl);
    }

    /**
     * @dataProvider newLabelKeys
     */
    public function testEveryNewRemediationLabelExistsInBothLocales(string $key): void
    {
        $en = $this->dig($this->lang('en'), 'MSC.securitySuite.remediation.label');
        $de = $this->dig($this->lang('de'), 'MSC.securitySuite.remediation.label');

        self::assertArrayHasKey($key, $en);
        self::assertArrayHasKey($key, $de);
        self::assertNotSame('', trim((string) $de[$key]));
        self::assertNotSame((string) $en[$key], (string) $de[$key], $key.' should be translated, not copied');
    }

    /** @return iterable<string, array{string}> */
    public static function newLabelKeys(): iterable
    {
        foreach (['secureFile', 'moveFile', 'deleteFile', 'resolvePackage', 'fixHeaders', 'applyCsp'] as $k) {
            yield $k => [$k];
        }
    }

    public function testEverySectionThatOwnsFindingsIncludesTheSectionIssueSummary(): void
    {
        foreach (['csp', 'headers', 'files', 'extensions', 'system', 'users', 'login', 'settings'] as $section) {
            $tpl = $this->file('contao/templates/be_security_suite_'.$section.'.html.twig');

            self::assertStringContainsString('_section_issues.html.twig', $tpl, $section);
            self::assertStringContainsString('_remediation_result.html.twig', $tpl, $section);
        }
    }

    public function testTheBulkControllerAcceptsSectionScopeAndTheDialogConfirmation(): void
    {
        $src = $this->file('src/Controller/Backend/RemediationController.php');

        self::assertStringContainsString("request->request->get('section')", $src);
        self::assertStringContainsString("'1' === (string) \$request->request->get('confirm_all')", $src);
        self::assertStringContainsString('storeResult', $src, 'a structured post-fix result flash is stored (#12)');
        // Still Pro-gated, token-checked and permission-checked.
        self::assertStringContainsString('EntitlementPolicy::REMEDIATION', $src);
        self::assertStringContainsString('isTokenValid', $src);
    }

    /**
     * @dataProvider localeBlocks
     */
    public function testEveryNewRemediationStringExistsInBothLocales(string $blockPath): void
    {
        $en = $this->lang('en');
        $de = $this->lang('de');

        $enBlock = $this->dig($en, $blockPath);
        $deBlock = $this->dig($de, $blockPath);

        self::assertIsArray($enBlock, $blockPath.' (en)');
        self::assertIsArray($deBlock, $blockPath.' (de)');
        self::assertSame(array_keys($enBlock), array_keys($deBlock), $blockPath.' key sets must match');

        foreach ($deBlock as $key => $value) {
            self::assertNotSame('', trim((string) $value), $blockPath.'.'.$key.' (de) must not be empty');
        }
    }

    /** @return iterable<string, array{string}> */
    public static function localeBlocks(): iterable
    {
        yield 'dialog' => ['MSC.securitySuite.remediation.dialog'];
        yield 'section' => ['MSC.securitySuite.remediation.section'];
        yield 'result' => ['MSC.securitySuite.remediation.result'];
    }

    public function testTheGermanDialogHasNoEnglishLeftovers(): void
    {
        $de = $this->dig($this->lang('de'), 'MSC.securitySuite.remediation.dialog');

        self::assertSame('Abbrechen', $de['cancel']);
        self::assertStringNotContainsString('Fix all', (string) $de['willFix']);
        self::assertStringContainsStringIgnoringCase('behoben', (string) $de['willFix']);
    }

    /**
     * @return array<string, mixed>
     */
    private function lang(string $locale): array
    {
        $GLOBALS['TL_LANG'] = [];
        require self::ROOT.'/contao/languages/'.$locale.'/default.php';
        $lang = $GLOBALS['TL_LANG'];
        unset($GLOBALS['TL_LANG']);

        return $lang;
    }

    private function dig(array $tree, string $path): mixed
    {
        foreach (explode('.', $path) as $segment) {
            if (!\is_array($tree) || !\array_key_exists($segment, $tree)) {
                return null;
            }
            $tree = $tree[$segment];
        }

        return $tree;
    }
}
