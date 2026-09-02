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
 * Parses the "Additional CSP rules" advanced field into a {@see CspDirectiveSet}.
 *
 * The field is never concatenated into a policy blindly: it is tokenised
 * (directives separated by `;` or newlines, sources by whitespace), each
 * directive name is checked against the vocabulary, each source token is
 * validated, reporting directives are rejected, and anything malformed is
 * reported as an actionable error rather than silently dropped.
 */
final class CspRuleParser
{
    public function __construct(private readonly ?CspCapabilities $capabilities = null)
    {
    }

    public function parse(?string $raw): CspRuleParseResult
    {
        $raw = trim((string) $raw);

        if ('' === $raw) {
            return new CspRuleParseResult(new CspDirectiveSet(), []);
        }

        $set = new CspDirectiveSet();
        $errors = [];
        $seen = [];
        $capabilities = $this->capabilities ?? new CspCapabilities();

        // Directives may be separated by ";" and/or newlines.
        $chunks = preg_split('/[;\r\n]+/', $raw) ?: [];

        foreach ($chunks as $chunk) {
            $chunk = trim(preg_replace('/\s+/', ' ', $chunk) ?? '');

            if ('' === $chunk) {
                continue;
            }

            $tokens = explode(' ', $chunk);
            $directive = strtolower(array_shift($tokens));

            if (CspVocabulary::isForbiddenDirective($directive)) {
                $errors[] = \sprintf('directiveForbidden:%s', $directive);

                continue;
            }

            if (CspVocabulary::isFlagDirective($directive)) {
                if ([] !== $tokens) {
                    $errors[] = \sprintf('flagTakesNoValue:%s', $directive);
                }

                $set->addFlag($directive);
                $seen[$directive] = true;

                continue;
            }

            if (!CspVocabulary::isSourceDirective($directive)) {
                $errors[] = \sprintf('directiveUnknown:%s', $directive);

                continue;
            }

            if (CspVocabulary::isLevel3Directive($directive) && !$capabilities->supports($directive)) {
                $errors[] = \sprintf('directiveUnsupported:%s', $directive);

                continue;
            }

            if (isset($seen[$directive])) {
                $errors[] = \sprintf('directiveDuplicate:%s', $directive);
            }

            $seen[$directive] = true;

            if ([] === $tokens) {
                $errors[] = \sprintf('directiveEmpty:%s', $directive);

                continue;
            }

            $valid = [];

            foreach ($tokens as $token) {
                $normalised = CspVocabulary::normaliseSource($token);

                if ('*' === $normalised || "'unsafe-eval'" === $normalised) {
                    // Technically valid CSP; the builder still records it, but a
                    // quality issue is raised. Keep it so the admin sees the
                    // effect of what they typed.
                    $valid[] = $normalised;

                    continue;
                }

                if (!CspVocabulary::isValidSource($normalised)) {
                    $errors[] = \sprintf('sourceInvalid:%s:%s', $directive, $token);

                    continue;
                }

                $valid[] = $normalised;
            }

            if ([] !== $valid) {
                $set->addSources($directive, $valid);
            }
        }

        return new CspRuleParseResult($set, $errors);
    }
}
