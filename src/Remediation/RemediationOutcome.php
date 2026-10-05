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
 * The result of remediating one finding.
 */
final readonly class RemediationOutcome
{
    public const FIXED = 'fixed';
    public const ALREADY_RESOLVED = 'already_resolved';
    public const VERIFICATION_FAILED = 'verification_failed';
    public const FAILED = 'failed';
    public const NOT_ELIGIBLE = 'not_eligible';
    public const SKIPPED_MANUAL = 'skipped_manual';
    public const ROLLED_BACK = 'rolled_back';
    /** The change is written and read back, but its runtime effect is only visible after the next scan. */
    public const APPLIED_PENDING = 'applied_pending';

    /**
     * @param list<string> $changes
     */
    public function __construct(
        public int $findingId,
        public string $checkKey,
        public string $status,
        public string $message,
        public array $changes = [],
        public ?int $remediationId = null,
        public bool $rollbackAvailable = false,
    ) {
    }

    public function succeeded(): bool
    {
        return self::FIXED === $this->status || self::ALREADY_RESOLVED === $this->status || self::APPLIED_PENDING === $this->status;
    }

    public function needsManualAction(): bool
    {
        return self::SKIPPED_MANUAL === $this->status || self::NOT_ELIGIBLE === $this->status;
    }
}
