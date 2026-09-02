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

namespace Vtinnovations\ContaoSecuritySuite\System;

use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRecord;

/**
 * Everything the System screen renders: grouped {@see SystemFact} lines, the
 * system security score from the last scan, and the currently-open findings in
 * the System security domains.
 */
final readonly class SystemReport
{
    /**
     * @param array<string, list<SystemFact>> $groups        group key => facts
     * @param list<FindingRecord>             $findings      open findings in the contao_core / server_configuration domains
     */
    public function __construct(
        public array $groups,
        public ?int $score,
        public array $findings,
        public ?\DateTimeImmutable $lastScanAt,
        public int $attentionCount,
    ) {
    }

    public function hasScore(): bool
    {
        return null !== $this->score;
    }
}
