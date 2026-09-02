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

use Vtinnovations\ContaoSecuritySuite\Enum\SecurityDiscipline;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;

/**
 * Correlated backend login-attack intelligence: the product's core
 * differentiation. `assessment` is a cautious, evidence-based phrasing
 * ("Possible credential-stuffing activity"), never a claim of compromise.
 */
final readonly class LoginIntelligence
{
    /**
     * @param list<string> $suggestedActions non-functional action identifiers for Stage 1
     */
    public function __construct(
        public int $failedAttempts,
        public string $username,
        public string $periodLabel,
        public int $distinctIps,
        public int $distinctCountries,
        public string $assessment,
        public Severity $severity,
        public TrendSeries $sparkline,
        public array $suggestedActions = [],
        public SecurityDiscipline $discipline = SecurityDiscipline::Monitor,
    ) {
    }
}
