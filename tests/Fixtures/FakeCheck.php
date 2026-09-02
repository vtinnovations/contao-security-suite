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

final class FakeCheck implements SecurityCheck
{
    public function __construct(
        private readonly string $key,
        private readonly string $category,
        private readonly CheckOutcome $outcome,
        private readonly int $weight = 10,
        private readonly Severity $severity = Severity::High,
        private readonly bool $throws = false,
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
            title: 'Fake: '.$this->key,
            summary: 'Fake check result',
            weight: $this->weight,
            evidence: ['fake evidence'],
        );
    }
}
