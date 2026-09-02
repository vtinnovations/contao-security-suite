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

namespace Vtinnovations\ContaoSecuritySuite\Tests\Navigation;

use PHPUnit\Framework\TestCase;
use Vtinnovations\ContaoSecuritySuite\Navigation\SecuritySuiteModule;

final class SecuritySuiteModuleTest extends TestCase
{
    public function testShipsTwelvePlannedSections(): void
    {
        self::assertCount(12, SecuritySuiteModule::cases());
    }

    public function testEveryValueIsPrefixedForNamespacing(): void
    {
        foreach (SecuritySuiteModule::cases() as $module) {
            self::assertStringStartsWith('security_suite_', $module->value);
        }
    }

    public function testSectionsExcludeTheDashboard(): void
    {
        $sections = SecuritySuiteModule::sections();

        self::assertCount(11, $sections);
        self::assertNotContains(SecuritySuiteModule::Dashboard, $sections);
    }

    public function testIconsAreUnique(): void
    {
        $icons = array_map(static fn (SecuritySuiteModule $m): string => $m->icon(), SecuritySuiteModule::cases());

        self::assertSame($icons, array_unique($icons));
    }

    public function testOnlyTheDashboardReportsAsDashboard(): void
    {
        foreach (SecuritySuiteModule::cases() as $module) {
            self::assertSame(SecuritySuiteModule::Dashboard === $module, $module->isDashboard());
        }
    }
}
