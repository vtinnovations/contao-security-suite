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

use Contao\CoreBundle\Config\ResourceFinder;
use Contao\CoreBundle\Twig\ContaoTwigUtil;
use Contao\CoreBundle\Twig\Loader\TemplateLocator;
use Contao\CoreBundle\Twig\Loader\ThemeNamespace;
use Doctrine\DBAL\DriverManager;
use PHPUnit\Framework\TestCase;

/**
 * Proves that the Security Suite backend templates resolve through Contao's own
 * template locator — the component that raised
 * "The template "security_suite/_page_header" could not be found in the
 * template hierarchy."
 *
 * Contao only folds a bundle's template subdirectories into the template
 * identifier when the bundle's `contao/templates` directory carries a
 * `.twig-root` marker file. These assertions run the real
 * {@see TemplateLocator} against this bundle.
 */
final class TwigTemplateResolutionTest extends TestCase
{
    private const ROOT = __DIR__.'/../..';

    private function locator(): TemplateLocator
    {
        // A connection with no schema: findThemeDirectories() catches the
        // resulting DriverException and returns no themes, exactly as during
        // early cache warmup.
        $connection = DriverManager::getConnection(['driver' => 'pdo_sqlite', 'memory' => true]);

        return new TemplateLocator(
            realpath(self::ROOT) ?: self::ROOT,
            new ResourceFinder(['VtinnovationsContaoSecuritySuiteBundle' => realpath(self::ROOT.'/contao') ?: self::ROOT.'/contao']),
            new ThemeNamespace(),
            $connection,
        );
    }

    public function testTwigRootMarkerIsPresent(): void
    {
        self::assertFileExists(self::ROOT.'/contao/templates/.twig-root');
    }

    /**
     * @return list<string> template identifiers (e.g. "security_suite/_shell")
     */
    private function discoveredIdentifiers(): array
    {
        $paths = $this->locator()->findResourcesPaths();
        self::assertArrayHasKey('VtinnovationsContaoSecuritySuiteBundle', $paths);

        // With the marker, contao/templates is a single namespace root: no
        // per-subdirectory paths are expanded.
        $roots = $paths['VtinnovationsContaoSecuritySuiteBundle'];
        self::assertCount(1, $roots, 'contao/templates should be one namespace root, not a set of flattened subdirectories');

        $identifiers = [];

        foreach ($this->locator()->findTemplates($roots[0]) as $shortName => $absolutePath) {
            $identifiers[] = ContaoTwigUtil::getIdentifier($shortName);
        }

        return $identifiers;
    }

    public function testSubdirectoryPartialsResolveWithTheirFullPathIdentifier(): void
    {
        $identifiers = $this->discoveredIdentifiers();

        self::assertContains('security_suite/_shell', $identifiers);
        self::assertContains('security_suite/_tabs', $identifiers);
        self::assertContains('security_suite/_ui', $identifiers);
        self::assertContains('security_suite/_icons', $identifiers);
        self::assertContains('be_security_suite_dashboard', $identifiers);
        self::assertContains('be_security_suite_section', $identifiers);

        // The broken (flattened) identifier must NOT be what got registered.
        self::assertNotContains('_shell', $identifiers);
    }

    public function testEveryContaoReferenceInEveryTemplateResolves(): void
    {
        $identifiers = array_flip($this->discoveredIdentifiers());
        $dir = self::ROOT.'/contao/templates';
        $missing = [];

        $rii = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS));

        foreach ($rii as $file) {
            if (!$file->isFile() || !str_ends_with($file->getFilename(), '.html.twig')) {
                continue;
            }

            preg_match_all('~@Contao/([A-Za-z0-9_./-]+)\.html\.twig~', (string) file_get_contents($file->getPathname()), $matches);

            foreach (array_unique($matches[1]) as $identifier) {
                if (!isset($identifiers[$identifier])) {
                    $missing[] = $file->getFilename().' -> @Contao/'.$identifier;
                }
            }
        }

        self::assertSame([], $missing, 'Unresolvable @Contao/ template references');
    }
}
