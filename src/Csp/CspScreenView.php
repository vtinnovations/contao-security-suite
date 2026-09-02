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

namespace Vtinnovations\ContaoSecuritySuite\Csp;

use Vtinnovations\ContaoSecuritySuite\Persistence\CspBackupRecord;
use Vtinnovations\ContaoSecuritySuite\Persistence\CspConfigRecord;

/**
 * Everything the CSP configuration screen renders for the currently selected
 * website root.
 */
final readonly class CspScreenView
{
    /**
     * @param list<SiteRoot>                  $roots
     * @param array<string, list<CspPreset>>  $presetsByCategory
     */
    public function __construct(
        public array $roots,
        public ?SiteRoot $selectedRoot,
        public CspConfigRecord $config,
        public CspBuildResult $build,
        public array $presetsByCategory,
        public ?CspBackupRecord $latestBackup,
        public bool $hasUnmanagedNativePolicy,
        public int $managedRootCount,
    ) {
    }

    public function hasRoots(): bool
    {
        return [] !== $this->roots;
    }

    public function isManaged(): bool
    {
        return $this->config->managed && null !== $this->selectedRoot && $this->selectedRoot->enableCsp;
    }

    public function isEnabled(): bool
    {
        return null !== $this->selectedRoot && $this->selectedRoot->enableCsp;
    }

    /** The native policy differs from what the Security Suite last wrote (drift / manual edit). */
    public function hasDrift(): bool
    {
        if (!$this->config->managed || null === $this->selectedRoot || null === $this->config->compiledPolicy) {
            return false;
        }

        return $this->normalise($this->selectedRoot->csp) !== $this->normalise($this->config->compiledPolicy);
    }

    public function reportingEnabledConflict(): bool
    {
        return $this->config->managed
            && null !== $this->selectedRoot
            && ($this->selectedRoot->cspReportOnly || $this->selectedRoot->cspReportLog);
    }

    public function canRestore(): bool
    {
        return null !== $this->latestBackup;
    }

    public function selectedPresetCount(): int
    {
        return \count($this->config->presets);
    }

    public function inlineStyleAttributeCompatSelected(): bool
    {
        return \in_array(CspPresetRegistry::INLINE_STYLE_ATTRIBUTES, $this->config->selectedPresetIds(), true);
    }

    /**
     * Whether the policy currently being previewed would block inline `style=`
     * attributes (no style-src-attr allowance, no `'unsafe-inline'` in style-src,
     * compatibility preset not selected). Drives the advisory that suggests the
     * compatibility preset — an "if you need it" hint, not a detection claim.
     */
    public function inlineStyleAttributesBlocked(): bool
    {
        if ($this->inlineStyleAttributeCompatSelected()) {
            return false;
        }

        $merged = $this->build->merged;

        // styles governed at all?
        if (!$merged->hasDirective('style-src') && !$merged->hasDirective('default-src')) {
            return false;
        }

        if ($merged->hasDirective('style-src-attr')) {
            return false;
        }

        $styleSources = $merged->hasDirective('style-src')
            ? $merged->sourcesFor('style-src')
            : $merged->sourcesFor('default-src');

        return !\in_array("'unsafe-inline'", $styleSources, true);
    }

    public function inlineStyleAttributeFallbackActive(): bool
    {
        return $this->build->hasIssue(CspValidationIssue::INLINE_STYLE_ATTR_FALLBACK);
    }

    public function inlineStyleAttributeGranularActive(): bool
    {
        return $this->build->hasIssue(CspValidationIssue::INLINE_STYLE_ATTR);
    }

    private function normalise(string $policy): string
    {
        return trim(preg_replace('/\s+/', ' ', $policy) ?? '');
    }
}
