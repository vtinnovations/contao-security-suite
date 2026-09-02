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

use Vtinnovations\ContaoSecuritySuite\Enum\FindingStatus;
use Vtinnovations\ContaoSecuritySuite\Enum\SecurityDiscipline;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;

/**
 * A prioritised security issue requiring attention.
 *
 * `title` and `summary` are evidence-derived descriptive strings: this is the
 * exact shape a real audit engine will produce later. `evidence` lists the
 * concrete observations the finding rests on so wording stays defensible.
 */
final readonly class SecurityFinding
{
    /**
     * @param list<string> $evidence
     */
    public function __construct(
        public string $id,
        public string $category,
        public Severity $severity,
        public FindingStatus $status,
        public string $title,
        public string $summary,
        public array $evidence = [],
        public ?string $affectedComponent = null,
        public ?\DateTimeImmutable $firstDetected = null,
        public ?\DateTimeImmutable $lastDetected = null,
        public bool $remediationAvailable = false,
        public SecurityDiscipline $discipline = SecurityDiscipline::Audit,
        public ?string $targetModule = null,
    ) {
    }
}
