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
use Vtinnovations\ContaoSecuritySuite\Csp\CspPresetCategory;
use Vtinnovations\ContaoSecuritySuite\Csp\CspPresetRegistry;
use Vtinnovations\ContaoSecuritySuite\Csp\CspVocabulary;

final class CspPresetRegistryTest extends TestCase
{
    private CspPresetRegistry $registry;

    protected function setUp(): void
    {
        $this->registry = new CspPresetRegistry();
    }

    public function testEveryPresetHasAKnownCategory(): void
    {
        foreach ($this->registry->all() as $preset) {
            self::assertContains($preset->category, CspPresetCategory::ordered(), $preset->id);
        }
    }

    public function testEveryPresetContributionCompilesToValidCsp(): void
    {
        $parser = new CspParser(new PolicyManager());

        foreach ($this->registry->all() as $preset) {
            $options = $preset->requiresInput() ? ['origins' => 'https://example.com https://cdn.example.com'] : [];
            $set = $preset->contribute($options);

            if ($set->isEmpty()) {
                continue;
            }

            // Every source a preset emits must be a valid CSP source and never a bare "*".
            foreach ($set->directives() as $directive) {
                foreach ($set->sourcesFor($directive) as $source) {
                    self::assertNotSame('*', $source, $preset->id.' emits a bare wildcard');
                    self::assertTrue(CspVocabulary::isValidSource($source), $preset->id.' -> '.$source);
                }
            }

            $parser->parseHeader($set->compile());
            $this->addToAssertionCount(1);
        }
    }

    public function testInputRequiringPresetsAreInertWhenNotConfigured(): void
    {
        foreach ($this->registry->all() as $preset) {
            if ($preset->requiresInput()) {
                self::assertTrue($preset->isInert([]), $preset->id.' must contribute nothing without input');
            }
        }
    }

    public function testYouTubePresetIncludesTheNocookieOrigin(): void
    {
        $set = $this->registry->get('youtube')?->contribute([]);

        self::assertNotNull($set);
        self::assertContains('https://www.youtube-nocookie.com', $set->sourcesFor('frame-src'));
        // Never a broad Google wildcard.
        self::assertNotContains('https://*.google.com', $set->sourcesFor('frame-src'));
    }

    public function testExternalIframePresetOnlyAddsExplicitOrigins(): void
    {
        $preset = $this->registry->get('external-iframe');

        self::assertNotNull($preset);
        self::assertTrue($preset->isInert([]));

        $set = $preset->contribute(['origins' => 'https://forms.example.org']);
        self::assertSame(['https://forms.example.org'], $set->sourcesFor('frame-src'));
    }
}
