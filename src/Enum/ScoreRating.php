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

namespace Vtinnovations\ContaoSecuritySuite\Enum;

/**
 * Textual classification of a numeric security score (0-100).
 */
enum ScoreRating: string
{
    case Critical = 'critical';
    case Poor = 'poor';
    case Fair = 'fair';
    case Good = 'good';
    case Excellent = 'excellent';

    public static function fromScore(int $score): self
    {
        $score = max(0, min(100, $score));

        return match (true) {
            $score >= 90 => self::Excellent,
            $score >= 75 => self::Good,
            $score >= 60 => self::Fair,
            $score >= 40 => self::Poor,
            default => self::Critical,
        };
    }

    /** Colour token for the design system. */
    public function token(): string
    {
        return match ($this) {
            self::Excellent, self::Good => 'positive',
            self::Fair => 'warning',
            self::Poor => 'high',
            self::Critical => 'critical',
        };
    }
}
