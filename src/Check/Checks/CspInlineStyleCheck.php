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

namespace Vtinnovations\ContaoSecuritySuite\Check\Checks;

use Vtinnovations\ContaoSecuritySuite\Check\CheckCategory;
use Vtinnovations\ContaoSecuritySuite\Check\CheckResult;
use Vtinnovations\ContaoSecuritySuite\Check\SecurityCheck;
use Vtinnovations\ContaoSecuritySuite\Csp\CspPresetRegistry;
use Vtinnovations\ContaoSecuritySuite\Csp\SiteRoot;
use Vtinnovations\ContaoSecuritySuite\Csp\SiteRootProvider;
use Vtinnovations\ContaoSecuritySuite\Enum\RemediationType;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Persistence\CspConfigRepository;

/**
 * Reports how each Security-Suite-managed website root treats *inline styles* —
 * a distinct, much lower-impact concern than `script-src 'unsafe-inline'`.
 *
 *  - strict (no inline-style allowance)         -> passed, full weight
 *  - `style-src-attr 'unsafe-inline'` (granular) -> informational, no score impact
 *  - `style-src 'unsafe-inline'` via the compat  -> warning, Low, small weight
 *    preset fallback (also permits inline <style>)
 *  - `style-src 'unsafe-inline'` via the legacy  -> warning, Medium, larger weight
 *    advanced opt-in
 *
 * The score reduction is deliberately proportional and explainable and is never
 * treated as equivalent to allowing inline scripts.
 */
final class CspInlineStyleCheck implements SecurityCheck
{
    private const WEIGHT_COMPAT = 2;
    private const WEIGHT_LEGACY = 5;

    public function __construct(
        private readonly SiteRootProvider $roots,
        private readonly CspConfigRepository $configs,
    ) {
    }

    public function key(): string
    {
        return 'csp.inline_styles';
    }

    public function category(): string
    {
        return CheckCategory::CSP;
    }

    public function run(): CheckResult
    {
        $managed = array_values(array_filter(
            $this->roots->roots(),
            fn (SiteRoot $r): bool => $r->enableCsp && $this->configs->forPage($r->id)->managed,
        ));

        if ([] === $managed) {
            return CheckResult::info('csp.inline_styles', CheckCategory::CSP, 'Inline style handling', 'No Security-Suite-managed website root has CSP enabled.');
        }

        $strict = $granular = $fallback = $legacy = [];

        foreach ($managed as $root) {
            $config = $this->configs->forPage($root->id);
            $policy = strtolower(preg_replace('/\s+/', ' ', $root->csp) ?? '');
            $compat = \in_array(CspPresetRegistry::INLINE_STYLE_ATTRIBUTES, $config->selectedPresetIds(), true);

            $hasAttr = str_contains($policy, "style-src-attr 'unsafe-inline'") || (bool) preg_match("/style-src-attr [^;]*'unsafe-inline'/", $policy);
            $hasStyleInline = (bool) preg_match("/(?:^|;\s*)style-src [^;]*'unsafe-inline'/", $policy);

            match (true) {
                $hasAttr => $granular[] = $root->label(),
                $hasStyleInline && $compat => $fallback[] = $root->label(),
                $hasStyleInline => $legacy[] = $root->label(),
                default => $strict[] = $root->label(),
            };
        }

        $evidence = array_merge(
            array_map(static fn (string $l): string => $l.': inline styles restricted', $strict),
            array_map(static fn (string $l): string => $l.": inline style attributes permitted (style-src-attr 'unsafe-inline')", $granular),
            array_map(static fn (string $l): string => $l.": inline style attributes permitted for compatibility (style-src 'unsafe-inline' fallback)", $fallback),
            array_map(static fn (string $l): string => $l.": all inline styles permitted (style-src 'unsafe-inline', legacy compatibility)", $legacy),
        );

        if ([] !== $legacy) {
            return CheckResult::warning(
                'csp.inline_styles',
                CheckCategory::CSP,
                self::WEIGHT_LEGACY,
                Severity::Medium,
                \sprintf('style-src permits all inline styles on %d website root(s)', \count($legacy)),
                "One or more managed roots use the legacy `style-src 'unsafe-inline'` opt-in, which also permits inline <style> blocks. Where only element style attributes are needed, switch to the “Inline style attributes” preset for a tighter policy. This does not affect script security.",
                $evidence,
                'tl_page (csp)',
                RemediationType::Guided,
            );
        }

        if ([] !== $fallback) {
            return CheckResult::warning(
                'csp.inline_styles',
                CheckCategory::CSP,
                self::WEIGHT_COMPAT,
                Severity::Low,
                \sprintf('Inline style attributes are permitted for compatibility on %d website root(s)', \count($fallback)),
                "The “Inline style attributes” compatibility preset is enabled. This Contao version has no `style-src-attr`, so the fallback `style-src 'unsafe-inline'` is used, which also permits inline <style> blocks until Contao gains `style-src-attr`. It is a small, deliberate relaxation and does not permit inline scripts or external resources.",
                $evidence,
                'tl_page (csp)',
                RemediationType::None,
            );
        }

        if ([] !== $granular) {
            return CheckResult::info(
                'csp.inline_styles',
                CheckCategory::CSP,
                'Inline style attributes are permitted (granular)',
                \sprintf("%d managed root(s) allow HTML style attributes via `style-src-attr 'unsafe-inline'`. Stylesheets, inline <style> blocks and scripts remain restricted — negligible security impact.", \count($granular)),
                $evidence,
            );
        }

        return CheckResult::passed(
            'csp.inline_styles',
            CheckCategory::CSP,
            self::WEIGHT_COMPAT,
            'Inline styles are restricted',
            \sprintf('All %d managed CSP policy/policies restrict inline styles.', \count($managed)),
            $evidence,
        );
    }
}
