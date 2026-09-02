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

namespace Vtinnovations\ContaoSecuritySuite\Model;

/**
 * Security scan status, from real persisted scan history.
 *
 * `hasRun = false` means no audit has ever completed — the UI then shows a
 * "run the first audit to establish a baseline" state instead of zeros.
 * `actionsEnabled` is now true: a real audit runs on demand.
 */
final readonly class ScanStatus
{
    public function __construct(
        public bool $hasRun,
        public ?\DateTimeImmutable $lastRun,
        public int $totalChecks,
        public int $passed,
        public int $warnings,
        public int $high,
        public int $critical,
        public ?int $score = null,
        public ?int $durationMs = null,
        public ?string $triggeredBy = null,
        public bool $actionsEnabled = true,
    ) {
    }

    public static function neverRun(int $totalChecks): self
    {
        return new self(false, null, $totalChecks, 0, 0, 0, 0);
    }

    public function failed(): int
    {
        return $this->high + $this->critical;
    }
}
