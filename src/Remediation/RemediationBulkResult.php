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

namespace Vtinnovations\ContaoSecuritySuite\Remediation;

/**
 * The outcome of a bulk remediation run (#11, #27): per-finding results plus
 * the headline counts.
 */
final readonly class RemediationBulkResult
{
    /**
     * @param list<RemediationOutcome> $outcomes
     */
    public function __construct(
        public string $scope,
        public array $outcomes,
        public int $fixed,
        public int $failed,
        public int $verificationFailed,
        public int $alreadyResolved,
        public int $skipped,
        public int $pending = 0,
    ) {
    }

    public static function fromOutcomes(string $scope, array $outcomes): self
    {
        $count = static fn (string $status): int => \count(array_filter($outcomes, static fn (RemediationOutcome $o): bool => $o->status === $status));

        return new self(
            scope: $scope,
            outcomes: array_values($outcomes),
            fixed: $count(RemediationOutcome::FIXED),
            failed: $count(RemediationOutcome::FAILED),
            verificationFailed: $count(RemediationOutcome::VERIFICATION_FAILED),
            alreadyResolved: $count(RemediationOutcome::ALREADY_RESOLVED),
            skipped: $count(RemediationOutcome::SKIPPED_MANUAL) + $count(RemediationOutcome::NOT_ELIGIBLE),
            pending: $count(RemediationOutcome::APPLIED_PENDING),
        );
    }

    public function attempted(): int
    {
        return \count($this->outcomes);
    }
}
