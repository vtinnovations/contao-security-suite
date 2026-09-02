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

/**
 * The Security Suite CSP preset catalogue.
 *
 * Every preset adds the *minimum* directives/sources a given integration
 * genuinely needs. Origins were derived from Contao's own content-element /
 * analytics templates (ce_youtube, ce_vimeo, analytics_matomo, analytics_google)
 * and the services' documented requirements. Nothing here whitelists a bare `*`.
 *
 * Adding a preset later is one entry in {@see self::define()}.
 */
final class CspPresetRegistry
{
    /** The inline-style-attribute compatibility preset (see {@see CspPolicyValidator}). */
    public const INLINE_STYLE_ATTRIBUTES = 'inline-style-attributes';

    /** @var array<string, CspPreset>|null */
    private ?array $presets = null;

    public function __construct(private readonly ?CspCapabilities $capabilities = null)
    {
    }

    /**
     * @return array<string, CspPreset>
     */
    public function all(): array
    {
        return $this->presets ??= $this->index($this->define());
    }

    public function get(string $id): ?CspPreset
    {
        return $this->all()[$id] ?? null;
    }

    /**
     * @return list<string>
     */
    public function ids(): array
    {
        return array_keys($this->all());
    }

    /**
     * @return array<string, list<CspPreset>> category => presets, in display order
     */
    public function byCategory(): array
    {
        $grouped = [];

        foreach (CspPresetCategory::ordered() as $category) {
            $grouped[$category] = [];
        }

        foreach ($this->all() as $preset) {
            $grouped[$preset->category][] = $preset;
        }

        return array_filter($grouped, static fn (array $list): bool => [] !== $list);
    }

    /**
     * @param list<CspPreset> $presets
     *
     * @return array<string, CspPreset>
     */
    private function index(array $presets): array
    {
        $indexed = [];

        foreach ($presets as $preset) {
            $indexed[$preset->id] = $preset;
        }

        return $indexed;
    }

    /**
     * @return list<CspPreset>
     */
    private function define(): array
    {
        $set = static fn (array $sources): CspDirectiveSet => new CspDirectiveSet($sources);
        $originsOption = new CspPresetOption('origins');
        $capabilities = $this->capabilities ?? new CspCapabilities();

        return [
            // ---- Core / general -------------------------------------------------
            new CspPreset('data-images', CspPresetCategory::CORE, static fn (): CspDirectiveSet => $set(['img-src' => ['data:']])),
            new CspPreset('blob-resources', CspPresetCategory::CORE, static fn (): CspDirectiveSet => $set(['img-src' => ['blob:'], 'media-src' => ['blob:']])),
            new CspPreset('inline-svg-styles', CspPresetCategory::CORE, static fn (): CspDirectiveSet => $set(['img-src' => ['data:']])),
            new CspPreset('worker-blob', CspPresetCategory::CORE, static fn (): CspDirectiveSet => $set(['worker-src' => ["'self'", 'blob:']])),

            // ---- Fonts ---------------------------------------------------------
            new CspPreset('google-fonts', CspPresetCategory::FONTS, static fn (): CspDirectiveSet => $set([
                'style-src' => ['https://fonts.googleapis.com'],
                'font-src' => ['https://fonts.gstatic.com'],
            ])),
            new CspPreset('external-fonts', CspPresetCategory::FONTS, static fn (): CspDirectiveSet => $set(['font-src' => ['https:', 'data:']]), broad: true),

            // ---- Media / services --------------------------------------------
            new CspPreset('youtube', CspPresetCategory::MEDIA, static fn (): CspDirectiveSet => $set([
                'frame-src' => ['https://www.youtube.com', 'https://www.youtube-nocookie.com'],
            ])),
            new CspPreset('vimeo', CspPresetCategory::MEDIA, static fn (): CspDirectiveSet => $set([
                'frame-src' => ['https://player.vimeo.com'],
            ])),
            new CspPreset('media-sources', CspPresetCategory::MEDIA, static fn (array $o): CspDirectiveSet => $set([
                'media-src' => (new CspPresetOption('origins'))->parseOrigins($o['origins'] ?? ''),
            ]), [$originsOption]),

            // ---- Analytics --------------------------------------------------
            new CspPreset('google-analytics', CspPresetCategory::ANALYTICS, static fn (): CspDirectiveSet => $set([
                'script-src' => ['https://www.googletagmanager.com', 'https://www.google-analytics.com'],
                'img-src' => ['https://www.google-analytics.com', 'https://www.googletagmanager.com'],
                'connect-src' => ['https://www.google-analytics.com', 'https://region1.google-analytics.com', 'https://analytics.google.com'],
            ])),
            new CspPreset('matomo', CspPresetCategory::ANALYTICS, static fn (array $o): CspDirectiveSet => (static function (array $origins) use ($set): CspDirectiveSet {
                if ([] === $origins) {
                    return new CspDirectiveSet();
                }

                return $set(['script-src' => $origins, 'img-src' => $origins, 'connect-src' => $origins]);
            })((new CspPresetOption('origins'))->parseOrigins($o['origins'] ?? '')), [$originsOption]),

            // ---- Maps ------------------------------------------------------
            new CspPreset('google-maps', CspPresetCategory::MAPS, static fn (): CspDirectiveSet => $set([
                'frame-src' => ['https://www.google.com'],
                'script-src' => ['https://maps.googleapis.com'],
                'img-src' => ['https://maps.gstatic.com', 'https://maps.googleapis.com'],
                'connect-src' => ['https://maps.googleapis.com'],
            ])),
            new CspPreset('openstreetmap', CspPresetCategory::MAPS, static fn (): CspDirectiveSet => $set([
                'img-src' => ['https://tile.openstreetmap.org', 'https://*.tile.openstreetmap.org'],
                'script-src' => ['https://unpkg.com'],
                'style-src' => ['https://unpkg.com'],
            ])),

            // ---- Frames / embedded content -------------------------------
            new CspPreset('external-iframe', CspPresetCategory::FRAMES, static fn (array $o): CspDirectiveSet => $set([
                'frame-src' => (new CspPresetOption('origins'))->parseOrigins($o['origins'] ?? ''),
            ]), [$originsOption]),

            // ---- Common frontend requirements ---------------------------
            new CspPreset('external-images', CspPresetCategory::FRONTEND, static fn (): CspDirectiveSet => $set(['img-src' => ['https:', 'data:']]), broad: true),
            new CspPreset('external-styles', CspPresetCategory::FRONTEND, static fn (array $o): CspDirectiveSet => $set([
                'style-src' => (new CspPresetOption('origins'))->parseOrigins($o['origins'] ?? ''),
            ]), [$originsOption]),
            new CspPreset('external-scripts', CspPresetCategory::FRONTEND, static fn (array $o): CspDirectiveSet => $set([
                'script-src' => (new CspPresetOption('origins'))->parseOrigins($o['origins'] ?? ''),
            ]), [$originsOption]),
            new CspPreset('api-connect', CspPresetCategory::FRONTEND, static fn (array $o): CspDirectiveSet => $set([
                'connect-src' => (new CspPresetOption('origins'))->parseOrigins($o['origins'] ?? ''),
            ]), [$originsOption]),

            // Inline style attributes — a deliberate, low-impact relaxation for
            // sites/extensions that apply element styles via `style=` attributes
            // or the CSSOM (`element.style.cssText`, `setAttribute('style', …)`).
            // Uses the granular `style-src-attr 'unsafe-inline'` where the
            // running Contao / Nelmio accepts it; otherwise falls back to
            // `style-src 'unsafe-inline'` (which also permits inline <style>
            // blocks until Contao gains style-src-attr). Never touches
            // `script-src` or the stylesheet directive's host list.
            new CspPreset(
                self::INLINE_STYLE_ATTRIBUTES,
                CspPresetCategory::FRONTEND,
                static fn (): CspDirectiveSet => $capabilities->supportsStyleSrcAttr()
                    ? new CspDirectiveSet(['style-src-attr' => ["'unsafe-inline'"]])
                    : new CspDirectiveSet(['style-src' => ["'unsafe-inline'"]]),
                compatibility: true,
            ),

            new CspPreset('upgrade-insecure', CspPresetCategory::FRONTEND, static fn (): CspDirectiveSet => (new CspDirectiveSet())->addFlag('upgrade-insecure-requests')),
        ];
    }
}
