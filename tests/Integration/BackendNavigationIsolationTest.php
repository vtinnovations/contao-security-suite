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
use Vtinnovations\ContaoSecuritySuite\Navigation\SecuritySuiteModule;

/**
 * REGRESSION — "the Security Suite entry in Contao's left navigation misaligns".
 *
 * Root cause: a stylesheet (`backend-nav.css`) was registered on EVERY backend page and restyled
 * Contao's own sidebar link with `#tl_navigation a.navigation.security_suite_dashboard { background:
 * var(--icon) …; padding-left: 22px }`. That higher-specificity shorthand reset the native
 * `background-color` (so the "current" / hover highlight disappeared) and stacked a second 22px indent on
 * Contao's own `padding: 6px 9px 6px 22px`; the result depended on which module was open. The fix removes
 * the global rule entirely: the entry is a normal, native Contao module link, and every rule of the
 * suite's own stylesheet is scoped under `.secsuite`.
 */
final class BackendNavigationIsolationTest extends TestCase
{
    private const ROOT = __DIR__.'/../..';

    public function testNoStylesheetIsInjectedOnEveryBackendPage(): void
    {
        self::assertFileDoesNotExist(self::ROOT.'/public/css/backend-nav.css');
        self::assertFileDoesNotExist(self::ROOT.'/src/EventListener/BackendAssetsListener.php');

        $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator(self::ROOT.'/src', \FilesystemIterator::SKIP_DOTS));

        foreach ($it as $file) {
            if ('php' === $file->getExtension()) {
                self::assertStringNotContainsString("TL_CSS", (string) file_get_contents($file->getPathname()), $file->getFilename().' must not register a global stylesheet');
            }
        }

        self::assertStringNotContainsString('BackendAssetsListener', (string) file_get_contents(self::ROOT.'/src/Resources/config/services.yaml'));
    }

    public function testTheSuiteStylesheetAndScriptAreOnlyAttachedToSuiteModules(): void
    {
        $config = (string) file_get_contents(self::ROOT.'/contao/config/config.php');

        // Contao loads a BE_MOD `stylesheet` / `javascript` only on that module's own page.
        self::assertStringContainsString("'stylesheet' => 'bundles/vtinnovationscontaosecuritysuite/css/security-suite.css'", $config);
        self::assertStringContainsString('$GLOBALS[\'BE_MOD\'][SecuritySuiteModule::GROUP]', $config);
        self::assertStringNotContainsString("\$GLOBALS['TL_CSS']", $config);
        self::assertStringNotContainsString("\$GLOBALS['TL_JAVASCRIPT']", $config);
    }

    public function testEveryRuleOfTheSuiteStylesheetIsScopedUnderTheSuiteRoot(): void
    {
        $css = (string) file_get_contents(self::ROOT.'/public/css/security-suite.css');
        $css = (string) preg_replace('#/\*.*?\*/#s', '', $css);

        $offenders = [];
        $buffer = '';

        foreach (str_split($css) as $char) {
            if ('{' === $char) {
                $selector = trim($buffer);
                $buffer = '';

                if ('' === $selector || str_starts_with($selector, '@') || preg_match('/^(from|to|\d+%)$/', $selector)) {
                    continue;
                }

                foreach (explode(',', $selector) as $part) {
                    $part = trim($part);

                    // custom-property blocks on :root would leak into Contao as well
                    if ('' !== $part && (!str_contains($part, 'secsuite') || preg_match('/^(:root|html|body|nav|ul|li|a|button|input|table|\.active|\.menu)\b/', $part) && !str_contains($part, 'secsuite'))) {
                        $offenders[] = $part;
                    }
                }
            } elseif ('}' === $char || ';' === $char) {
                $buffer = '';
            } else {
                $buffer .= $char;
            }
        }

        self::assertSame([], array_values(array_unique($offenders)), 'generic selectors would leak into Contao\'s own backend (navigation, forms, tables)');
        self::assertDoesNotMatchRegularExpression('/#tl_navigation|#left|\.menu_level|a\.navigation|\.tl_/', $css, 'the suite never restyles Contao\'s own sidebar or core classes');
    }

    public function testTheSuiteDoesNotRestyleTheNativeSidebarAnywhere(): void
    {
        foreach (['public/css', 'public/js', 'contao/templates'] as $dir) {
            $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator(self::ROOT.'/'.$dir, \FilesystemIterator::SKIP_DOTS));

            foreach ($it as $file) {
                $source = (string) file_get_contents($file->getPathname());
                self::assertStringNotContainsString('#tl_navigation', $source, $file->getFilename());
                self::assertStringNotContainsString('a.navigation.security_suite', $source, $file->getFilename());
            }
        }
    }

    public function testTheSuiteHasExactlyOneNativeNavigationEntryAndKeepsItsInternalTopTabs(): void
    {
        // one visible Contao menu entry (native markup), everything else is reached through the in-module tabs
        $visible = array_filter(SecuritySuiteModule::cases(), static fn (SecuritySuiteModule $m): bool => !$m->hideInBackendNavigation());
        self::assertCount(1, $visible);
        self::assertTrue(array_values($visible)[0]->isDashboard());
        self::assertSame('system', SecuritySuiteModule::GROUP, 'it sits in the native SYSTEM group');

        $tabs = array_map(static fn (SecuritySuiteModule $m): string => $m->value, SecuritySuiteModule::cases());
        self::assertSame([
            'security_suite_dashboard', 'security_suite_issues', 'security_suite_events', 'security_suite_login',
            'security_suite_csp', 'security_suite_headers', 'security_suite_users', 'security_suite_files',
            'security_suite_extensions', 'security_suite_system', 'security_suite_reports', 'security_suite_settings',
        ], $tabs, 'the twelve internal tabs are intact and in order');

        $shell = (string) file_get_contents(self::ROOT.'/contao/templates/security_suite/_tabs.html.twig');
        self::assertStringContainsString('secsuite-tabs', $shell);
    }

    public function testNavigationTextIsTranslated(): void
    {
        $backup = $GLOBALS['TL_LANG'] ?? null;

        foreach (['en', 'de'] as $locale) {
            $GLOBALS['TL_LANG'] = [];
            include self::ROOT.'/contao/languages/'.$locale.'/default.php';
            $lang = $GLOBALS['TL_LANG']['MSC']['securitySuite'];

            self::assertNotEmpty($lang['nav']['label'], $locale);
            foreach (SecuritySuiteModule::cases() as $m) {
                self::assertNotEmpty($lang['tabs'][$m->value], $locale.' tab '.$m->value);
            }
        }

        null === $backup ? ($GLOBALS['TL_LANG'] = []) : ($GLOBALS['TL_LANG'] = $backup);
    }
}
