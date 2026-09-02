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

namespace Vtinnovations\ContaoSecuritySuite\Tests\Fixtures;

use Vtinnovations\ContaoSecuritySuite\Check\CheckResult;
use Vtinnovations\ContaoSecuritySuite\Check\SecurityCheck;
use Vtinnovations\ContaoSecuritySuite\Enum\CheckOutcome;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;

/**
 * A check whose verdict can be flipped at runtime, so a test can model
 * "the condition is still present" vs "the fix worked" for the verifier.
 */
final class MutableCheck implements SecurityCheck
{
    public CheckOutcome $outcome = CheckOutcome::Failed;
    public Severity $severity = Severity::High;
    public bool $throws = false;

    public function __construct(
        private readonly string $key,
        private readonly string $category = 'monitoring',
        private readonly int $weight = 10,
    ) {
    }

    public function key(): string
    {
        return $this->key;
    }

    public function category(): string
    {
        return $this->category;
    }

    public function run(): CheckResult
    {
        if ($this->throws) {
            throw new \RuntimeException('boom in '.$this->key);
        }

        return new CheckResult(
            key: $this->key,
            category: $this->category,
            outcome: $this->outcome,
            severity: $this->severity,
            title: 'Mutable: '.$this->key,
            summary: 'Mutable check result',
            weight: $this->weight,
        );
    }
}
