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
 * A mutable, order-preserving map of CSP directive => source list, plus a set of
 * valueless flag directives.
 *
 * This is the Security Suite's own working representation while a policy is
 * being merged. {@see self::compile()} produces the canonical, deterministic
 * header string that is stored in `tl_page.csp`.
 */
final class CspDirectiveSet
{
    /** @var array<string, list<string>> */
    private array $sources = [];

    /** @var array<string, true> */
    private array $flags = [];

    /**
     * @param array<string, list<string>> $sources
     * @param list<string>                $flags
     */
    public function __construct(array $sources = [], array $flags = [])
    {
        foreach ($sources as $directive => $list) {
            $this->addSources($directive, $list);
        }

        foreach ($flags as $flag) {
            $this->addFlag($flag);
        }
    }

    /**
     * @param list<string> $sources
     */
    public function addSources(string $directive, array $sources): self
    {
        $directive = strtolower(trim($directive));

        if (!CspVocabulary::isSourceDirective($directive)) {
            return $this;
        }

        foreach ($sources as $source) {
            $normalised = CspVocabulary::normaliseSource($source);

            if ('' === $normalised) {
                continue;
            }

            $this->sources[$directive] ??= [];

            if (!\in_array($normalised, $this->sources[$directive], true)) {
                $this->sources[$directive][] = $normalised;
            }
        }

        return $this;
    }

    public function addFlag(string $directive): self
    {
        $directive = strtolower(trim($directive));

        if (CspVocabulary::isFlagDirective($directive)) {
            $this->flags[$directive] = true;
        }

        return $this;
    }

    public function merge(self $other): self
    {
        foreach ($other->sources as $directive => $list) {
            $this->addSources($directive, $list);
        }

        foreach (array_keys($other->flags) as $flag) {
            $this->addFlag($flag);
        }

        return $this;
    }

    public function isEmpty(): bool
    {
        return [] === $this->sources && [] === $this->flags;
    }

    /**
     * @return list<string>
     */
    public function directives(): array
    {
        return array_merge(array_keys($this->sources), array_keys($this->flags));
    }

    /**
     * @return list<string>
     */
    public function sourcesFor(string $directive): array
    {
        return $this->sources[strtolower($directive)] ?? [];
    }

    public function hasDirective(string $directive): bool
    {
        $directive = strtolower($directive);

        return isset($this->sources[$directive]) || isset($this->flags[$directive]);
    }

    /**
     * Returns a copy with `'self'` guaranteed as the first source of every
     * source-list directive that is not explicitly `'none'`. Applied to the
     * final merged policy so a preset that introduces e.g. `img-src` never
     * accidentally narrows the policy by dropping the same-origin fallback.
     */
    public function withSelfFallback(): self
    {
        $clone = clone $this;
        $clone->sources = [];

        foreach ($this->sources as $directive => $list) {
            // "-attr" directives (style-src-attr, script-src-attr) only take
            // keywords/hashes — 'self' would be inert noise.
            if (CspVocabulary::isAttrDirective($directive)) {
                $clone->sources[$directive] = $list;

                continue;
            }

            // 'none' is exclusive: a directive that contains it collapses to it.
            if (\in_array("'none'", $list, true)) {
                $clone->sources[$directive] = ["'none'"];

                continue;
            }

            $withoutSelf = array_values(array_filter($list, static fn (string $s): bool => "'self'" !== $s));
            $clone->sources[$directive] = ["'self'", ...$withoutSelf];
        }

        $clone->flags = $this->flags;

        return $clone;
    }

    /**
     * The canonical, deterministic header string: directives in vocabulary
     * order, sources sorted (keywords first, then schemes, then hosts), joined
     * with "; ".
     */
    public function compile(): string
    {
        $parts = [];
        $directives = $this->directives();

        usort($directives, static fn (string $a, string $b): int => CspVocabulary::order($a) <=> CspVocabulary::order($b) ?: strcmp($a, $b));

        foreach ($directives as $directive) {
            if (isset($this->flags[$directive])) {
                $parts[] = $directive;

                continue;
            }

            $sources = $this->sortSources($this->sources[$directive]);

            if ([] === $sources) {
                continue;
            }

            $parts[] = $directive.' '.implode(' ', $sources);
        }

        return implode('; ', $parts);
    }

    /**
     * The compiled policy split into one line per directive, for the preview.
     *
     * @return list<string>
     */
    public function lines(): array
    {
        $compiled = $this->compile();

        return '' === $compiled ? [] : array_map('trim', explode(';', $compiled));
    }

    /**
     * @param list<string> $sources
     *
     * @return list<string>
     */
    private function sortSources(array $sources): array
    {
        $sources = array_values(array_unique($sources));

        // 'none' is exclusive.
        if (\in_array("'none'", $sources, true)) {
            return ["'none'"];
        }

        usort($sources, static function (string $a, string $b): int {
            $rank = static function (string $s): int {
                if (str_starts_with($s, "'")) {
                    return 0; // keywords / nonces / hashes
                }

                if (1 === preg_match('/^[a-z][a-z0-9+.\-]*:$/i', $s)) {
                    return 1; // bare schemes
                }

                return 2; // hosts
            };

            return $rank($a) <=> $rank($b) ?: strcmp($a, $b);
        });

        return $sources;
    }
}
