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

namespace Vtinnovations\ContaoSecuritySuite\Tests\Backend;

use PHPUnit\Framework\TestCase;
use Vtinnovations\ContaoSecuritySuite\Backend\SecuritySuitePageTrait;
use Vtinnovations\ContaoSecuritySuite\Navigation\SecuritySuiteModule;

final class SecuritySuitePageTraitTest extends TestCase
{
    /** @var object{tabs: \Closure} */
    private object $subject;

    protected function setUp(): void
    {
        $this->subject = new class() {
            use SecuritySuitePageTrait;

            /** @return list<array{key: string, icon: string, label: string, active: bool}> */
            public function tabs(SecuritySuiteModule $current): array
            {
                return $this->suiteTabs($current);
            }
        };

        $GLOBALS['TL_LANG']['MOD'] = [];
        $GLOBALS['TL_LANG']['MSC'] = [];
        require __DIR__.'/../../contao/languages/en/modules.php';
        require __DIR__.'/../../contao/languages/en/default.php';
    }

    protected function tearDown(): void
    {
        unset($GLOBALS['TL_LANG']);
    }

    public function testBuildsOneTabPerSectionInEnumOrder(): void
    {
        $tabs = $this->subject->tabs(SecuritySuiteModule::Dashboard);

        self::assertCount(12, $tabs);
        self::assertSame(
            array_map(static fn (SecuritySuiteModule $m): string => $m->value, SecuritySuiteModule::cases()),
            array_column($tabs, 'key'),
        );
    }

    public function testExactlyOneTabIsActiveAndItMatchesTheCurrentSection(): void
    {
        foreach (SecuritySuiteModule::cases() as $current) {
            $tabs = $this->subject->tabs($current);
            $active = array_values(array_filter($tabs, static fn (array $t): bool => $t['active']));

            self::assertCount(1, $active, $current->value);
            self::assertSame($current->value, $active[0]['key']);
        }
    }

    public function testTabsUseTheDedicatedTabLabels(): void
    {
        $tabs = $this->subject->tabs(SecuritySuiteModule::Csp);
        $byKey = array_column($tabs, 'label', 'key');

        // The Dashboard's tab caption ("Dashboard") is deliberately different
        // from its left-navigation label ("Security Suite").
        self::assertSame('Dashboard', $byKey['security_suite_dashboard']);
        self::assertSame('Security Suite', $GLOBALS['TL_LANG']['MOD']['security_suite_dashboard'][0]);
        self::assertSame('CSP', $byKey['security_suite_csp']);
    }

    public function testFallsBackToTheModuleKeyWhenNoLabelIsLoaded(): void
    {
        $GLOBALS['TL_LANG']['MOD'] = [];
        $GLOBALS['TL_LANG']['MSC'] = [];

        $tabs = $this->subject->tabs(SecuritySuiteModule::Dashboard);

        self::assertSame('security_suite_dashboard', $tabs[0]['label']);
    }
}
