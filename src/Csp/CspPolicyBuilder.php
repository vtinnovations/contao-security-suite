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

use Vtinnovations\ContaoSecuritySuite\Enum\Severity;

/**
 * Compiles a single canonical Content Security Policy from the safe baseline,
 * the selected presets, the advanced custom rules and (optionally) an existing
 * native policy that should be preserved.
 *
 * Merge algorithm:
 *  1. start from the baseline (unless disabled);
 *  2. merge each selected preset's contribution (a preset requiring input that
 *     was left empty contributes nothing and is reported);
 *  3. merge the parsed custom rules;
 *  4. merge the preserved native policy's sources;
 *  5. add `'self'` as the first source of every source-list directive that is
 *     not `'none'` (so introducing e.g. `img-src` never drops same-origin);
 *  6. deduplicate, sort deterministically, quote keywords, join with "; ".
 *
 * The result is always validated ({@see CspPolicyValidator}) before it is
 * considered applicable.
 */
final class CspPolicyBuilder
{
    public function __construct(
        private readonly CspPresetRegistry $presets,
        private readonly CspRuleParser $ruleParser,
        private readonly CspPolicyValidator $validator,
    ) {
    }

    /**
     * The secure baseline: same-origin default, no plugins, no base-tag
     * injection, framing only by same origin. Deliberately minimal so
     * `default-src` fallback covers unspecified directives and Contao's native
     * nonce machinery keeps working.
     */
    public function baseline(): CspDirectiveSet
    {
        return new CspDirectiveSet([
            'default-src' => ["'self'"],
            'object-src' => ["'none'"],
            'base-uri' => ["'self'"],
            'frame-ancestors' => ["'self'"],
        ]);
    }

    public function build(CspBuildRequest $request): CspBuildResult
    {
        $baseline = $request->includeBaseline ? $this->baseline() : new CspDirectiveSet();

        $fromPresets = new CspDirectiveSet();
        $presetsNeedingInput = [];

        foreach ($request->selectedPresets as $selected) {
            $preset = $this->presets->get($selected['id']);

            if (null === $preset) {
                continue;
            }

            $contribution = $preset->contribute($selected['options']);

            if ($contribution->isEmpty() && $preset->requiresInput()) {
                $presetsNeedingInput[] = $preset->id;

                continue;
            }

            $fromPresets->merge($contribution);
        }

        $parsed = $this->ruleParser->parse($request->customRules);
        $fromCustom = $parsed->directiveSet;

        $preserved = new CspDirectiveSet();

        if (null !== $request->preservedPolicy && '' !== trim($request->preservedPolicy)) {
            $preserved = $this->ruleParser->parse($request->preservedPolicy)->directiveSet;
        }

        $merged = (new CspDirectiveSet())
            ->merge($baseline)
            ->merge($fromPresets)
            ->merge($fromCustom)
            ->merge($preserved)
            ->withSelfFallback();

        $headerString = $merged->compile();

        // The inline-style-attribute compatibility preset makes a deliberate,
        // graded style relaxation acceptable — tell the validator so it grades
        // it as advisory rather than blocking.
        $inlineStyleAttrCompat = \in_array(CspPresetRegistry::INLINE_STYLE_ATTRIBUTES, $request->presetIds(), true);

        $issues = $this->validator->validate(
            $headerString,
            $request->allowUnsafeInlineScript,
            $request->allowUnsafeInlineStyle,
            $inlineStyleAttrCompat,
        );

        foreach ($presetsNeedingInput as $presetId) {
            $issues[] = new CspValidationIssue(CspValidationIssue::PRESET_NEEDS_INPUT, Severity::Low, detail: $presetId);
        }

        foreach ($parsed->errors as $error) {
            $issues[] = new CspValidationIssue(CspValidationIssue::CUSTOM_RULE_ERROR, Severity::Medium, detail: $error, blocking: true);
        }

        return new CspBuildResult(
            baseline: $baseline,
            fromPresets: $fromPresets,
            fromCustom: $fromCustom,
            preserved: $preserved,
            merged: $merged,
            headerString: $headerString,
            issues: $issues,
            customErrors: $parsed->errors,
            presetsNeedingInput: $presetsNeedingInput,
        );
    }
}
