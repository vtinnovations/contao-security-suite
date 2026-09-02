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

use Contao\CoreBundle\Csp\CspParser;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;

/**
 * Validates a compiled CSP header string.
 *
 *  1. Level 3 support: a `-elem` / `-attr` directive that the installed
 *     Contao / Nelmio parser does not accept is a clear, blocking error
 *     ({@see CspValidationIssue::LEVEL3_UNSUPPORTED}) — the Security Suite never
 *     writes an unstorable policy.
 *  2. Syntax: parsed through Contao's own {@see CspParser} — the exact check
 *     Contao's `tl_page.csp` save-callback runs.
 *  3. Quality: deterministic checks — empty policy, missing default-src, bare
 *     wildcard sources, `'unsafe-eval'`, `'unsafe-inline'` in a script
 *     directive (blocking without opt-in), inline-style handling (see below),
 *     over-broad frame-src / script-src.
 *
 * Inline styles are graded, not lumped together:
 *  - `style-src-attr 'unsafe-inline'`  -> {@see CspValidationIssue::INLINE_STYLE_ATTR}
 *    (advisory, Low) — the granular, low-impact way to allow HTML `style=`
 *    attributes; stylesheets, `<style>` blocks and scripts stay restricted.
 *  - `style-src 'unsafe-inline'` while the inline-style-attribute compatibility
 *    preset is active -> {@see CspValidationIssue::INLINE_STYLE_ATTR_FALLBACK}
 *    (advisory, Low) — the fallback used when this Contao version has no
 *    `style-src-attr`; also permits inline `<style>` blocks until then.
 *  - `style-src 'unsafe-inline'` via the explicit legacy advanced opt-in
 *    -> {@see CspValidationIssue::UNSAFE_INLINE_STYLE} (advisory, Medium).
 *  - `style-src 'unsafe-inline'` with neither -> blocking.
 *
 * `script-src` is never relaxed by any of this.
 */
final class CspPolicyValidator
{
    public function __construct(
        private readonly ?CspParser $cspParser = null,
        private readonly ?CspCapabilities $capabilities = null,
    ) {
    }

    /**
     * @return list<CspValidationIssue>
     */
    public function validate(
        string $headerString,
        bool $allowUnsafeInlineScript = false,
        bool $allowUnsafeInlineStyle = false,
        bool $inlineStyleAttrCompat = false,
    ): array {
        $headerString = trim($headerString);

        if ('' === $headerString) {
            return [new CspValidationIssue(CspValidationIssue::EMPTY_POLICY, Severity::High, blocking: true)];
        }

        $directives = $this->explode($headerString);
        $capabilities = $this->capabilities ?? new CspCapabilities();

        // ---- 1. Level 3 support ---------------------------------------
        foreach (array_keys($directives) as $directive) {
            if (CspVocabulary::isLevel3Directive($directive) && !$capabilities->supports($directive)) {
                return [new CspValidationIssue(CspValidationIssue::LEVEL3_UNSUPPORTED, Severity::High, $directive, blocking: true)];
            }
        }

        // ---- 2. syntax (Contao / Nelmio) ----------------------------
        if (null !== $this->cspParser) {
            try {
                $this->cspParser->parseHeader($headerString);
            } catch (\Throwable $e) {
                return [new CspValidationIssue(CspValidationIssue::INVALID_SYNTAX, Severity::High, detail: $e->getMessage(), blocking: true)];
            }
        }

        // ---- 3. quality --------------------------------------------
        $issues = [];

        if (!isset($directives['default-src'])) {
            $issues[] = new CspValidationIssue(CspValidationIssue::NO_DEFAULT_SRC, Severity::Medium);
        }

        foreach ($directives as $directive => $sources) {
            if (\in_array('*', $sources, true)) {
                $issues[] = new CspValidationIssue(CspValidationIssue::WILDCARD_SOURCE, Severity::High, $directive);
            }

            if (\in_array("'unsafe-eval'", $sources, true)) {
                $issues[] = new CspValidationIssue(CspValidationIssue::UNSAFE_EVAL, Severity::Medium, $directive);
            }

            if (\in_array("'unsafe-inline'", $sources, true)) {
                $issues[] = $this->classifyUnsafeInline($directive, $allowUnsafeInlineScript, $allowUnsafeInlineStyle, $inlineStyleAttrCompat);
            }
        }

        if (isset($directives['frame-src']) && $this->isBroad($directives['frame-src'])) {
            $issues[] = new CspValidationIssue(CspValidationIssue::BROAD_FRAME_SRC, Severity::Medium, 'frame-src');
        }

        if (isset($directives['script-src']) && $this->isBroad($directives['script-src'])) {
            $issues[] = new CspValidationIssue(CspValidationIssue::BROAD_SCRIPT_SRC, Severity::High, 'script-src');
        }

        return array_values(array_filter($issues));
    }

    /**
     * @param list<CspValidationIssue> $issues
     */
    public function hasBlocking(array $issues): bool
    {
        foreach ($issues as $issue) {
            if ($issue->isBlocking()) {
                return true;
            }
        }

        return false;
    }

    private function classifyUnsafeInline(
        string $directive,
        bool $allowUnsafeInlineScript,
        bool $allowUnsafeInlineStyle,
        bool $inlineStyleAttrCompat,
    ): ?CspValidationIssue {
        // Script side — never relaxed to "fix CSS".
        if (\in_array($directive, ['script-src', 'script-src-elem', 'default-src'], true)) {
            return new CspValidationIssue(CspValidationIssue::UNSAFE_INLINE_SCRIPT, Severity::High, $directive, blocking: !$allowUnsafeInlineScript);
        }

        if ('script-src-attr' === $directive) {
            // Rare, but still a script relaxation.
            return new CspValidationIssue(CspValidationIssue::UNSAFE_INLINE_SCRIPT, Severity::Medium, $directive, blocking: !$allowUnsafeInlineScript);
        }

        // Style side — graded.
        if (\in_array($directive, ['style-src-attr', 'style-src-elem'], true)) {
            return 'style-src-attr' === $directive
                ? new CspValidationIssue(CspValidationIssue::INLINE_STYLE_ATTR, Severity::Low, $directive)
                : new CspValidationIssue(CspValidationIssue::UNSAFE_INLINE_STYLE, Severity::Medium, $directive, blocking: !$allowUnsafeInlineStyle);
        }

        if ('style-src' === $directive) {
            if ($inlineStyleAttrCompat) {
                return new CspValidationIssue(CspValidationIssue::INLINE_STYLE_ATTR_FALLBACK, Severity::Low, $directive);
            }

            return new CspValidationIssue(CspValidationIssue::UNSAFE_INLINE_STYLE, Severity::Medium, $directive, blocking: !$allowUnsafeInlineStyle);
        }

        return null;
    }

    /**
     * @return array<string, list<string>>
     */
    private function explode(string $headerString): array
    {
        $out = [];

        foreach (array_filter(array_map('trim', explode(';', $headerString))) as $part) {
            $tokens = preg_split('/\s+/', $part) ?: [];
            $directive = strtolower(array_shift($tokens) ?? '');

            if ('' !== $directive) {
                $out[$directive] = array_values($tokens);
            }
        }

        return $out;
    }

    /**
     * @param list<string> $sources
     */
    private function isBroad(array $sources): bool
    {
        foreach ($sources as $source) {
            if (\in_array($source, ['*', 'https:', 'http:'], true)) {
                return true;
            }
        }

        return false;
    }
}
