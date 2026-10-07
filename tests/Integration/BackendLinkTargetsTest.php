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

use Contao\CoreBundle\DataContainer\PaletteBuilder;
use PHPUnit\Framework\TestCase;
use Vtinnovations\ContaoSecuritySuite\Check\CheckCategory;
use Vtinnovations\ContaoSecuritySuite\Navigation\SecuritySuiteModule;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationCatalog;

/**
 * Every `do=` value the suite links to must be a backend module that exists: one of the suite's own
 * sections (registered in contao/config/config.php) or a module Contao core itself registers.
 * `do=headers` and `do=user_group` are not either, and rendered as "Back end module ... is not
 * defined in the BE_MOD array".
 */
final class BackendLinkTargetsTest extends TestCase
{
    private const ROOT = __DIR__.'/../..';

    /** @return list<string> */
    private function registeredSuiteModules(): array
    {
        $previous = $GLOBALS['BE_MOD'] ?? null;
        $GLOBALS['BE_MOD'] = [];
        include self::ROOT.'/contao/config/config.php';
        $modules = array_keys($GLOBALS['BE_MOD'][SecuritySuiteModule::GROUP] ?? []);
        null === $previous ? $GLOBALS['BE_MOD'] = [] : $GLOBALS['BE_MOD'] = $previous;

        return $modules;
    }

    private function isNativeModule(string $key): bool
    {
        $core = \dirname((string) (new \ReflectionClass(PaletteBuilder::class))->getFileName(), 3).'/contao/config/config.php';

        return 1 === preg_match('/^\t\t\''.preg_quote($key, '/').'\' => array\s*\(/m', (string) file_get_contents($core));
    }

    private function assertResolvable(string $module, string $where): void
    {
        self::assertTrue(
            \in_array($module, $this->registeredSuiteModules(), true) || $this->isNativeModule($module),
            sprintf('"do=%s" (%s) is neither a Security Suite section nor a Contao core module.', $module, $where),
        );
    }

    public function testEverySuiteSectionIsRegisteredAsABackendModule(): void
    {
        $registered = $this->registeredSuiteModules();

        foreach (SecuritySuiteModule::cases() as $case) {
            self::assertContains($case->value, $registered, $case->name);
        }
    }

    public function testTheCertificateHealthInstructionsDoNotLinkToDoHeaders(): void
    {
        $catalog = new RemediationCatalog();

        self::assertSame(SecuritySuiteModule::Headers->value, $catalog->assistModule('ssl_tls.certificate_health'));
        self::assertNotSame('headers', $catalog->assistModule('ssl_tls.certificate_health'));

        $guidance = (string) file_get_contents(self::ROOT.'/src/Remediation/Guidance/TlsGuidance.php');
        self::assertStringNotContainsString('do=headers', $guidance);
        self::assertStringContainsString('do=security_suite_headers', $guidance);
    }

    public function testEveryCatalogAssistTargetResolves(): void
    {
        $catalog = new RemediationCatalog();

        foreach (array_keys($catalog->all()) as $checkKey) {
            $module = $catalog->assistModule($checkKey);

            if (null !== $module) {
                $this->assertResolvable($module, 'catalog '.$checkKey);
            }
        }
    }

    public function testEveryCheckCategoryTargetResolves(): void
    {
        foreach (CheckCategory::ids() as $id) {
            $module = CheckCategory::targetModule($id);

            if (null !== $module) {
                $this->assertResolvable($module, 'category '.$id);
            }
        }
    }

    public function testEveryLiteralDoInSourceAndTemplatesResolves(): void
    {
        $iterator = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator(self::ROOT, \FilesystemIterator::SKIP_DOTS));
        $seen = 0;

        foreach ($iterator as $file) {
            $path = $file->getPathname();

            if (!preg_match('~/(src|contao/templates)/.*\.(php|twig)$~', $path)) {
                continue;
            }

            $code = (string) file_get_contents($path);
            preg_match_all('/(?:[?&]do=|[\'"]do[\'"]\s*=>\s*[\'"]|\bdo:\s*[\'"])([a-z_]+)/', $code, $matches);

            foreach ($matches[1] as $module) {
                ++$seen;
                $this->assertResolvable($module, substr($path, \strlen(self::ROOT) + 1));
            }
        }

        self::assertGreaterThan(20, $seen, 'The scan must actually find the links it guards.');
    }

    public function testNoInternalSectionIsLinkedByItsBareName(): void
    {
        foreach (['headers', 'csp', 'extensions', 'system', 'reports', 'events', 'user_group'] as $bare) {
            self::assertFalse($this->isNativeModule($bare), $bare.' is a core module after all; adjust this guard.');
            self::assertNotContains($bare, $this->registeredSuiteModules());
        }
    }
}
