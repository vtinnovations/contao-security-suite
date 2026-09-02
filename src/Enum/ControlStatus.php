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
 * State of a security control shown in the configuration/status overview.
 *
 * {@see self::NotMonitored} is used when the Security Suite has not evaluated a
 * control at all — it must never be shown as Healthy in that case.
 */
enum ControlStatus: string
{
    case Healthy = 'healthy';
    case NeedsAttention = 'needs_attention';
    case Disabled = 'disabled';
    case NotConfigured = 'not_configured';
    case NotMonitored = 'not_monitored';
    case Unknown = 'unknown';

    public function token(): string
    {
        return match ($this) {
            self::Healthy => 'positive',
            self::NeedsAttention => 'warning',
            self::Disabled => 'high',
            self::NotConfigured, self::NotMonitored, self::Unknown => 'neutral',
        };
    }

    public function icon(): string
    {
        return match ($this) {
            self::Healthy => 'severity-healthy',
            self::NeedsAttention => 'severity-warning',
            self::Disabled => 'severity-high',
            self::NotConfigured, self::NotMonitored, self::Unknown => 'severity-info',
        };
    }
}
