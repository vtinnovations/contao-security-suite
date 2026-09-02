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

use Nelmio\SecurityBundle\ContentSecurityPolicy\DirectiveSet;

/**
 * What the *installed* Contao / Nelmio CSP parser actually accepts.
 *
 * CSP Level 3 split the coarse `style-src` / `script-src` directives into
 * `-elem` (stylesheets / `<style>` blocks / `<script>` elements) and `-attr`
 * (HTML `style=` / `onclick=` attributes and the CSSOM `cssText` /
 * `setAttribute('style', …)` operations). `style-src-attr` is the correct,
 * granular way to permit inline style attributes without loosening `style-src`.
 *
 * Contao 5.7 bundles nelmio/security-bundle 3.x, whose {@see DirectiveSet}
 * directive list does **not** yet include the `-elem` / `-attr` directives, so
 * `Contao\CoreBundle\Csp\CspParser::parseHeader()` throws on them and a policy
 * containing one could never be stored in — or served from — `tl_page.csp`.
 *
 * This service is the single place that knowledge lives. The moment a newer
 * Contao / nelmio adds the directives, {@see CspPolicyBuilder} starts emitting
 * the granular form automatically, with no other change.
 */
final class CspCapabilities
{
    /** @var array<string, bool> */
    private array $cache = [];

    /**
     * @param \Closure(string): bool|null $probe overrides the directive-support
     *                                           check; production leaves this null
     */
    public function __construct(private readonly ?\Closure $probe = null)
    {
    }

    /**
     * A capability set that reflects a Contao / Nelmio with CSP Level 3 support
     * (for tests and for a future upgrade).
     */
    public static function withLevel3Support(): self
    {
        return new self(static fn (string $directive): bool => \in_array($directive, CspVocabulary::LEVEL3_DIRECTIVES, true));
    }

    public function supportsStyleSrcAttr(): bool
    {
        return $this->accepts('style-src-attr');
    }

    public function supportsStyleSrcElem(): bool
    {
        return $this->accepts('style-src-elem');
    }

    public function supportsScriptSrcAttr(): bool
    {
        return $this->accepts('script-src-attr');
    }

    public function supportsScriptSrcElem(): bool
    {
        return $this->accepts('script-src-elem');
    }

    public function supports(string $level3Directive): bool
    {
        return \in_array($level3Directive, CspVocabulary::LEVEL3_DIRECTIVES, true) && $this->accepts($level3Directive);
    }

    private function accepts(string $directive): bool
    {
        return $this->cache[$directive] ??= null !== $this->probe
            ? ($this->probe)($directive)
            : (class_exists(DirectiveSet::class) && \array_key_exists($directive, DirectiveSet::getNames()));
    }
}
