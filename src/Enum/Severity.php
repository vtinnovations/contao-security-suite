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
 * The single severity vocabulary shared by findings, events, controls and KPI
 * cards.
 *
 * Severity is never communicated by colour alone: every case also carries an
 * icon name and a stable string value that maps to an accessible text label.
 */
enum Severity: string
{
    case Critical = 'critical';
    case High = 'high';
    case Warning = 'warning';
    case Medium = 'medium';
    case Low = 'low';
    case Info = 'info';
    case Success = 'success';
    case Healthy = 'healthy';

    /**
     * Ordering weight, highest first. Warning and Medium deliberately share a
     * rank: they are the same tier with different wording in different contexts.
     */
    public function rank(): int
    {
        return match ($this) {
            self::Critical => 60,
            self::High => 50,
            self::Warning, self::Medium => 30,
            self::Low => 20,
            self::Info => 10,
            self::Success, self::Healthy => 0,
        };
    }

    /**
     * Colour token consumed by the design system. Distinct from the raw value so
     * that several severities can safely map to one visual treatment.
     */
    public function token(): string
    {
        return match ($this) {
            self::Critical => 'critical',
            self::High => 'high',
            self::Warning, self::Medium => 'warning',
            self::Low => 'low',
            self::Info => 'info',
            self::Success, self::Healthy => 'positive',
        };
    }

    /** Icon identifier from the suite icon sprite. */
    public function icon(): string
    {
        return match ($this) {
            self::Critical => 'severity-critical',
            self::High => 'severity-high',
            self::Warning, self::Medium => 'severity-warning',
            self::Low => 'severity-low',
            self::Info => 'severity-info',
            self::Success => 'severity-success',
            self::Healthy => 'severity-healthy',
        };
    }

    public function isNegative(): bool
    {
        return $this->rank() >= self::Low->rank() && self::Info !== $this;
    }
}
