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

namespace Vtinnovations\ContaoSecuritySuite\Check;

use Vtinnovations\ContaoSecuritySuite\Enum\CheckOutcome;
use Vtinnovations\ContaoSecuritySuite\Enum\RemediationType;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingInput;

/**
 * The outcome of running one {@see SecurityCheck}.
 */
final readonly class CheckResult
{
    /**
     * @param list<string> $evidence concrete observations the verdict rests on
     */
    public function __construct(
        public string $key,
        public string $category,
        public CheckOutcome $outcome,
        public Severity $severity,
        public string $title,
        public string $summary,
        public int $weight,
        public array $evidence = [],
        public ?string $affectedComponent = null,
        public RemediationType $remediationType = RemediationType::Manual,
    ) {
    }

    public static function passed(string $key, string $category, int $weight, string $title, string $summary, array $evidence = []): self
    {
        return new self($key, $category, CheckOutcome::Passed, Severity::Healthy, $title, $summary, $weight, $evidence, remediationType: RemediationType::None);
    }

    public static function info(string $key, string $category, string $title, string $summary, array $evidence = []): self
    {
        return new self($key, $category, CheckOutcome::Info, Severity::Info, $title, $summary, 0, $evidence, remediationType: RemediationType::None);
    }

    public static function warning(string $key, string $category, int $weight, Severity $severity, string $title, string $summary, array $evidence = [], ?string $component = null, RemediationType $remediation = RemediationType::Manual): self
    {
        return new self($key, $category, CheckOutcome::Warning, $severity, $title, $summary, $weight, $evidence, $component, $remediation);
    }

    public static function failed(string $key, string $category, int $weight, Severity $severity, string $title, string $summary, array $evidence = [], ?string $component = null, RemediationType $remediation = RemediationType::Manual): self
    {
        return new self($key, $category, CheckOutcome::Failed, $severity, $title, $summary, $weight, $evidence, $component, $remediation);
    }

    public function producesFinding(): bool
    {
        return $this->outcome->producesFinding();
    }

    public function toFindingInput(): FindingInput
    {
        return new FindingInput(
            checkKey: $this->key,
            category: $this->category,
            severity: $this->severity,
            title: $this->title,
            summary: $this->summary,
            evidence: $this->evidence,
            affectedComponent: $this->affectedComponent,
            remediationType: $this->remediationType,
            scoreWeight: $this->weight,
        );
    }
}
