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
 * The Content Security Policy directive and keyword vocabulary the Security
 * Suite writes.
 *
 * It is intentionally a subset of, and validated against, Contao's / Nelmio's
 * parser ({@see \Contao\CoreBundle\Csp\CspParser}): the Security Suite compiles
 * a clean canonical header string, then Contao's own parser is the final gate
 * before it is stored in `tl_page.csp`.
 *
 * Report/reporting directives are deliberately excluded — this feature keeps
 * CSP reporting and logging disabled.
 */
final class CspVocabulary
{
    /**
     * Source-list directives, in the deterministic order the compiled policy
     * emits them. `default-src` first, fetch directives grouped, document /
     * navigation directives last.
     *
     * @var list<string>
     */
    public const SOURCE_DIRECTIVES = [
        'default-src',
        'script-src',
        'script-src-elem',
        'script-src-attr',
        'style-src',
        'style-src-elem',
        'style-src-attr',
        'img-src',
        'font-src',
        'connect-src',
        'media-src',
        'object-src',
        'frame-src',
        'child-src',
        'worker-src',
        'manifest-src',
        'prefetch-src',
        'form-action',
        'frame-ancestors',
        'base-uri',
    ];

    /**
     * CSP Level 3 "-attr" directives. They govern inline `style=` / event-handler
     * attributes and the equivalent CSSOM operations; only keywords, hashes and
     * nonces are meaningful in them — a host or `'self'` source is inert, so
     * these are excluded from the same-origin fallback.
     *
     * @var list<string>
     */
    public const ATTR_DIRECTIVES = [
        'style-src-attr',
        'script-src-attr',
    ];

    /**
     * CSP Level 3 directives that some supported Contao / Nelmio versions do not
     * yet accept. The Security Suite only ever emits these when
     * {@see CspCapabilities} confirms they are supported.
     *
     * @var list<string>
     */
    public const LEVEL3_DIRECTIVES = [
        'script-src-elem',
        'script-src-attr',
        'style-src-elem',
        'style-src-attr',
    ];

    /**
     * Valueless directives the Security Suite allows (e.g. from custom rules).
     *
     * @var list<string>
     */
    public const FLAG_DIRECTIVES = [
        'upgrade-insecure-requests',
        'block-all-mixed-content',
    ];

    /**
     * Directives that must never be written by the Security Suite (reporting /
     * logging / deprecated). Rejected in custom rules.
     *
     * @var list<string>
     */
    public const FORBIDDEN_DIRECTIVES = [
        'report-uri',
        'report-to',
        'plugin-types',
    ];

    /**
     * CSP keywords that must be single-quoted in a source list.
     *
     * @var list<string>
     */
    public const KEYWORDS = [
        'self',
        'none',
        'unsafe-inline',
        'unsafe-eval',
        'wasm-unsafe-eval',
        'strict-dynamic',
        'unsafe-hashes',
        'report-sample',
    ];

    public static function isSourceDirective(string $directive): bool
    {
        return \in_array($directive, self::SOURCE_DIRECTIVES, true);
    }

    public static function isFlagDirective(string $directive): bool
    {
        return \in_array($directive, self::FLAG_DIRECTIVES, true);
    }

    public static function isForbiddenDirective(string $directive): bool
    {
        return \in_array($directive, self::FORBIDDEN_DIRECTIVES, true);
    }

    public static function isAttrDirective(string $directive): bool
    {
        return \in_array($directive, self::ATTR_DIRECTIVES, true);
    }

    public static function isLevel3Directive(string $directive): bool
    {
        return \in_array($directive, self::LEVEL3_DIRECTIVES, true);
    }

    public static function isKnownDirective(string $directive): bool
    {
        return self::isSourceDirective($directive) || self::isFlagDirective($directive);
    }

    /**
     * Ordering weight for deterministic output. Unknown directives sort last,
     * alphabetically.
     */
    public static function order(string $directive): int
    {
        $index = array_search($directive, self::SOURCE_DIRECTIVES, true);

        if (false !== $index) {
            return $index;
        }

        $flagIndex = array_search($directive, self::FLAG_DIRECTIVES, true);

        return false !== $flagIndex ? 100 + $flagIndex : 900;
    }

    /**
     * Normalises a single source token: quotes a bare keyword, lower-cases a
     * scheme, leaves hosts / nonces / hashes untouched.
     */
    public static function normaliseSource(string $source): string
    {
        $source = trim($source);

        if ('' === $source) {
            return '';
        }

        $unquoted = trim($source, "'");

        if (\in_array($unquoted, self::KEYWORDS, true)) {
            return "'".$unquoted."'";
        }

        // Bare scheme, e.g. "data:", "https:", "blob:", "mediastream:"
        if (1 === preg_match('/^[a-z][a-z0-9+.\-]*:$/i', $source)) {
            return strtolower($source);
        }

        return $source;
    }

    /**
     * Whether a normalised source token is syntactically acceptable as a CSP
     * source: a quoted keyword, a scheme, a host expression, or a nonce/hash.
     */
    public static function isValidSource(string $source): bool
    {
        if ('' === $source) {
            return false;
        }

        // Quoted keyword or nonce/hash
        if (1 === preg_match("/^'(?:[a-z-]+|nonce-[A-Za-z0-9+\/=_-]+|sha(?:256|384|512)-[A-Za-z0-9+\/=]+)'$/i", $source)) {
            return \in_array(trim($source, "'"), self::KEYWORDS, true)
                || str_starts_with(trim($source, "'"), 'nonce-')
                || (bool) preg_match('/^sha(256|384|512)-/i', trim($source, "'"));
        }

        // Bare scheme
        if (1 === preg_match('/^[a-z][a-z0-9+.\-]*:$/i', $source)) {
            return true;
        }

        // Host source: optional scheme, optional wildcard label, host, optional
        // port, optional path. Rejects a bare "*" (handled separately as a
        // quality issue, still technically valid CSP but never emitted here).
        return 1 === preg_match(
            '#^(?:[a-z][a-z0-9+.\-]*://)?(?:\*\.)?[a-z0-9\-]+(?:\.[a-z0-9\-]+)*(?::[0-9]+|:\*)?(?:/[^\s,;]*)?$#i',
            $source,
        ) || '*' === $source;
    }
}
