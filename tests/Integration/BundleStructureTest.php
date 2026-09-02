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
use Symfony\Component\Yaml\Yaml;
use Vtinnovations\ContaoSecuritySuite\Backend\CspModule;
use Vtinnovations\ContaoSecuritySuite\Backend\DashboardModule;
use Vtinnovations\ContaoSecuritySuite\Backend\EventsModule;
use Vtinnovations\ContaoSecuritySuite\Backend\ExtensionsModule;
use Vtinnovations\ContaoSecuritySuite\Backend\FilesModule;
use Vtinnovations\ContaoSecuritySuite\Backend\HeadersModule;
use Vtinnovations\ContaoSecuritySuite\Backend\IssuesModule;
use Vtinnovations\ContaoSecuritySuite\Backend\LoginModule;
use Vtinnovations\ContaoSecuritySuite\Backend\ReportsModule;
use Vtinnovations\ContaoSecuritySuite\Backend\SettingsModule;
use Vtinnovations\ContaoSecuritySuite\Backend\SystemModule;
use Vtinnovations\ContaoSecuritySuite\Backend\UsersModule;
use Vtinnovations\ContaoSecuritySuite\Navigation\SecuritySuiteModule;

/**
 * Wiring checks that do not need a booted Contao kernel: the BE_MOD
 * registration, the service definitions, the translation resources and the
 * templates every dashboard partial pulls in.
 */
final class BundleStructureTest extends TestCase
{
    private const ROOT = __DIR__.'/../..';

    public function testConfigRegistersTheSuiteInsideContaosSystemGroup(): void
    {
        $GLOBALS['BE_MOD'] = [];
        require self::ROOT.'/contao/config/config.php';

        // No dedicated top-level group any more: everything lives in Contao's
        // core "system" group (the "Settings" section).
        self::assertArrayNotHasKey('security_suite', $GLOBALS['BE_MOD']);
        self::assertArrayHasKey('system', $GLOBALS['BE_MOD']);
        self::assertCount(12, $GLOBALS['BE_MOD']['system']);

        $dashboard = $GLOBALS['BE_MOD']['system']['security_suite_dashboard'];
        self::assertSame(DashboardModule::class, $dashboard['callback']);
        // The single visible entry point: not hidden.
        self::assertArrayNotHasKey('hideInNavigation', $dashboard);
        self::assertContains('bundles/vtinnovationscontaosecuritysuite/css/security-suite.css', (array) $dashboard['stylesheet']);
        self::assertContains('bundles/vtinnovationscontaosecuritysuite/js/security-suite.js', $dashboard['javascript']);
        self::assertContains('bundles/vtinnovationscontaosecuritysuite/js/dashboard.js', $dashboard['javascript']);

        // Every other section: registered (so its route resolves and is
        // permission-checked) but hidden from the left navigation.
        self::assertSame(IssuesModule::class, $GLOBALS['BE_MOD']['system']['security_suite_issues']['callback']);
        self::assertSame(EventsModule::class, $GLOBALS['BE_MOD']['system']['security_suite_events']['callback']);
        self::assertSame(LoginModule::class, $GLOBALS['BE_MOD']['system']['security_suite_login']['callback']);
        self::assertSame(CspModule::class, $GLOBALS['BE_MOD']['system']['security_suite_csp']['callback']);
        self::assertSame(HeadersModule::class, $GLOBALS['BE_MOD']['system']['security_suite_headers']['callback']);
        self::assertSame(UsersModule::class, $GLOBALS['BE_MOD']['system']['security_suite_users']['callback']);
        self::assertSame(FilesModule::class, $GLOBALS['BE_MOD']['system']['security_suite_files']['callback']);
        self::assertSame(ExtensionsModule::class, $GLOBALS['BE_MOD']['system']['security_suite_extensions']['callback']);
        self::assertSame(SystemModule::class, $GLOBALS['BE_MOD']['system']['security_suite_system']['callback']);
        self::assertSame(ReportsModule::class, $GLOBALS['BE_MOD']['system']['security_suite_reports']['callback']);
        self::assertSame(SettingsModule::class, $GLOBALS['BE_MOD']['system']['security_suite_settings']['callback']);

        foreach (['security_suite_issues', 'security_suite_events', 'security_suite_login', 'security_suite_csp', 'security_suite_headers', 'security_suite_users', 'security_suite_files', 'security_suite_extensions', 'security_suite_system', 'security_suite_reports', 'security_suite_settings'] as $hidden) {
            self::assertTrue($GLOBALS['BE_MOD']['system'][$hidden]['hideInNavigation'] ?? false, $hidden);
        }

        unset($GLOBALS['BE_MOD']);
    }

    public function testServicesYamlIsValidAndExcludesValueObjects(): void
    {
        $services = Yaml::parseFile(self::ROOT.'/src/Resources/config/services.yaml', Yaml::PARSE_CUSTOM_TAGS);

        $exclude = implode(' ', $services['services']['Vtinnovations\ContaoSecuritySuite\\']['exclude']);

        foreach (['Model', 'Enum', 'Navigation', 'Backend', 'EventRecord', 'CheckResult', 'EditionProfile.php', 'EditionState.php', 'EntitlementDeniedException.php'] as $needle) {
            self::assertStringContainsString($needle, $exclude, $needle.' must be excluded from autowiring');
        }

        self::assertSame(
            'Vtinnovations\ContaoSecuritySuite\Dashboard\SecurityDashboardDataProvider',
            $services['services']['Vtinnovations\ContaoSecuritySuite\Dashboard\DashboardDataProviderInterface']['alias'],
        );
    }

    public function testStorageTablesAreDeclaredForContaoMigrate(): void
    {
        foreach (['tl_secsuite_event', 'tl_secsuite_scan', 'tl_secsuite_finding', 'tl_secsuite_finding_history', 'tl_secsuite_csp_config', 'tl_secsuite_csp_backup', 'tl_secsuite_snapshot', 'tl_secsuite_header_config', 'tl_secsuite_file_baseline', 'tl_secsuite_setting', 'tl_secsuite_setting_log', 'tl_secsuite_remediation'] as $table) {
            $file = self::ROOT.'/contao/dca/'.$table.'.php';
            self::assertFileExists($file);

            $GLOBALS['TL_DCA'] = [];
            require $file;

            self::assertArrayHasKey('sql', $GLOBALS['TL_DCA'][$table]['config'], $table);
            self::assertArrayHasKey('id', $GLOBALS['TL_DCA'][$table]['config']['sql']['keys'], $table);
            self::assertNotEmpty($GLOBALS['TL_DCA'][$table]['fields'], $table);

            unset($GLOBALS['TL_DCA']);
        }
    }

    public function testEveryCheckHasAUniqueStableKey(): void
    {
        $keys = [];

        foreach (glob(self::ROOT.'/src/Check/Checks/*.php') as $file) {
            $source = file_get_contents($file);
            self::assertMatchesRegularExpression("~public function key\\(\\): string\\s*\\{\\s*return '[a-z0-9._]+';~", $source, basename($file));

            preg_match("~return '([a-z0-9._]+)';~", $source, $m);
            $keys[] = $m[1];
        }

        self::assertSame($keys, array_unique($keys), 'check keys must be unique');
        self::assertGreaterThanOrEqual(9, \count($keys));
    }

    public function testEveryReferencedDashboardPartialExists(): void
    {
        $dir = self::ROOT.'/contao/templates';
        $root = file_get_contents($dir.'/be_security_suite_dashboard.html.twig');

        preg_match_all('~@Contao/(security_suite/[\w./-]+\.html\.twig)~', $root, $matches);
        self::assertNotEmpty($matches[1]);

        foreach (array_unique($matches[1]) as $partial) {
            self::assertFileExists($dir.'/'.$partial, $partial);
        }
    }

    public function testEnglishAndGermanNavigationLabelsExistForEverySection(): void
    {
        $GLOBALS['TL_LANG'] = [];
        require self::ROOT.'/contao/languages/en/modules.php';
        require self::ROOT.'/contao/languages/de/modules.php';
        require self::ROOT.'/contao/languages/en/default.php';

        foreach (SecuritySuiteModule::cases() as $module) {
            self::assertArrayHasKey($module->value, $GLOBALS['TL_LANG']['MOD'], $module->value);
            self::assertIsArray($GLOBALS['TL_LANG']['MOD'][$module->value]);
            // Every section has a horizontal-tab caption.
            self::assertArrayHasKey($module->value, $GLOBALS['TL_LANG']['MSC']['securitySuite']['tabs'], $module->value);
        }

        // The entry point's navigation label is the whole-suite name.
        self::assertSame('Security Suite', $GLOBALS['TL_LANG']['MOD']['security_suite_dashboard'][0]);
        self::assertSame('Dashboard', $GLOBALS['TL_LANG']['MSC']['securitySuite']['tabs']['security_suite_dashboard']);

        unset($GLOBALS['TL_LANG']);
    }

    public function testEnglishDefaultLabelsCoverTheDashboardContract(): void
    {
        $GLOBALS['TL_LANG'] = [];
        require self::ROOT.'/contao/languages/en/default.php';
        $labels = $GLOBALS['TL_LANG']['MSC']['securitySuite'];

        foreach (['demo', 'dashboard', 'score', 'severity', 'discipline', 'kpi', 'activity', 'findings', 'issues', 'breakdown', 'controls', 'events', 'timeline', 'login', 'usernames', 'sources', 'csp', 'cspPage', 'scan', 'trend', 'sections', 'tabs', 'issuesPage', 'eventsPage', 'loginPage', 'filters', 'pagination'] as $key) {
            self::assertArrayHasKey($key, $labels, $key);
        }

        self::assertCount(8, $labels['severity']);
        self::assertCount(11, $labels['sections']['meta']);

        unset($GLOBALS['TL_LANG']);
    }
}
