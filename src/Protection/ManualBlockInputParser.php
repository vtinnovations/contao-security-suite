<?php

declare(strict_types=1);

namespace Vtinnovations\ContaoSecuritySuite\Protection;

/**
 * Parses the administrator's multiline manual-block field. Validation and
 * canonicalisation stay in IpMatcher so the UI cannot use a different IP/CIDR
 * grammar from the enforcement engine.
 */
final class ManualBlockInputParser
{
    public function __construct(private readonly IpMatcher $matcher)
    {
    }

    public function parse(string $raw): ManualBlockInputResult
    {
        $targets = [];
        $invalid = [];
        $duplicates = 0;
        $lines = preg_split('/\R/', $raw) ?: [];

        foreach ($lines as $index => $line) {
            $value = trim($line);

            if ('' === $value) {
                continue;
            }

            $reason = null;
            $canonical = str_contains($value, '*')
                ? $this->wildcardToCidr($value, $reason)
                : $this->matcher->canonicalise($value);

            if (null === $canonical) {
                $invalid[] = ['number' => $index + 1, 'value' => $value] + (null !== $reason ? ['reason' => $reason] : []);
                continue;
            }

            if (!in_array($canonical, $targets, true)) {
                $targets[] = $canonical;
            } else {
                ++$duplicates;
            }
        }

        return new ManualBlockInputResult($targets, $invalid, $duplicates);
    }

    /**
     * Turns a trailing IPv4 wildcard into the canonical CIDR the matcher already understands:
     * `42.110.161.*` → `42.110.161.0/24`, `42.110.*.*` → `42.110.0.0/16`, `42.*.*.*` → `42.0.0.0/8`.
     *
     * Only trailing wildcards on four dotted decimal octets qualify. A wildcard anywhere else
     * (`42.*.161.*`, `42.110.*.5`) is ambiguous and rejected, and so is `*.*.*.*`, which is the
     * whole IPv4 internet and not a sensible manual block. This only rewrites the notation; matching
     * stays with {@see IpMatcher}, so there is exactly one containment implementation.
     *
     * @param string|null $reason set to 'wildcard_pattern' or 'wildcard_global' when rejected
     */
    private function wildcardToCidr(string $value, ?string &$reason): ?string
    {
        $reason = 'wildcard_pattern';
        $parts = explode('.', $value);

        if (4 !== \count($parts)) {
            return null;
        }

        $fixed = [];
        $wild = false;

        foreach ($parts as $part) {
            if ('*' === $part) {
                $wild = true;

                continue;
            }

            // After the first wildcard every remaining octet must be one too (trailing only).
            if ($wild || 1 !== preg_match('/^(0|[1-9][0-9]{0,2})$/', $part) || (int) $part > 255) {
                return null;
            }

            $fixed[] = (int) $part;
        }

        if ([] === $fixed) {
            $reason = 'wildcard_global';

            return null;
        }

        $reason = null;
        $prefix = 8 * \count($fixed);
        $octets = array_pad($fixed, 4, 0);

        return $this->matcher->canonicalise(implode('.', $octets).'/'.$prefix);
    }
}
