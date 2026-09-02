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
 * The output of {@see CspPolicyBuilder::build()}: the merged, canonical policy
 * plus the individual contribution layers (so the preview can distinguish
 * baseline / preset / custom), and every validation issue and input error.
 */
final readonly class CspBuildResult
{
    /**
     * @param list<CspValidationIssue> $issues
     * @param list<string>             $customErrors   `type:detail` codes from the rule parser
     * @param list<string>             $presetsNeedingInput preset ids selected but left un-configured
     */
    public function __construct(
        public CspDirectiveSet $baseline,
        public CspDirectiveSet $fromPresets,
        public CspDirectiveSet $fromCustom,
        public CspDirectiveSet $preserved,
        public CspDirectiveSet $merged,
        public string $headerString,
        public array $issues,
        public array $customErrors,
        public array $presetsNeedingInput,
    ) {
    }

    public function hasIssue(string $code): bool
    {
        foreach ($this->issues as $issue) {
            if ($issue->code === $code) {
                return true;
            }
        }

        return false;
    }

    public function isValid(): bool
    {
        if ([] !== $this->customErrors) {
            return false;
        }

        foreach ($this->issues as $issue) {
            if ($issue->isBlocking()) {
                return false;
            }
        }

        return true;
    }

    /**
     * Issues that are advisory (non-blocking) — shown as warnings, don't stop a save.
     *
     * @return list<CspValidationIssue>
     */
    public function warnings(): array
    {
        return array_values(array_filter($this->issues, static fn (CspValidationIssue $i): bool => !$i->isBlocking()));
    }

    /**
     * @return list<CspValidationIssue>
     */
    public function blockingIssues(): array
    {
        return array_values(array_filter($this->issues, static fn (CspValidationIssue $i): bool => $i->isBlocking()));
    }
}
