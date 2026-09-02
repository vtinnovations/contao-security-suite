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
 * A user-supplied input a preset needs — e.g. the list of permitted origins for
 * an "external iframe" or "custom API" preset. A preset with an option field
 * contributes nothing until the field is filled, so "Select all" can never
 * silently produce an over-broad policy.
 */
final readonly class CspPresetOption
{
    public const TYPE_ORIGINS = 'origins';

    public function __construct(
        public string $name,
        public string $type = self::TYPE_ORIGINS,
    ) {
    }

    /**
     * Splits and validates a raw multi-origin text value (newline / comma /
     * space separated) into normalised host/scheme sources.
     *
     * @return list<string>
     */
    public function parseOrigins(string $raw): array
    {
        $tokens = preg_split('/[\s,]+/', trim($raw)) ?: [];
        $out = [];

        foreach ($tokens as $token) {
            $token = CspVocabulary::normaliseSource($token);

            if ('' === $token || '*' === $token) {
                continue;
            }

            if (CspVocabulary::isValidSource($token) && !\in_array($token, $out, true)) {
                $out[] = $token;
            }
        }

        return $out;
    }
}
