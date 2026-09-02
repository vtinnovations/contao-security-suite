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

namespace Vtinnovations\ContaoSecuritySuite\Reports;

/**
 * The report the Reports module can produce.
 */
enum ReportType: string
{
    case CurrentSecurity = 'current_security';
    case Scan = 'scan';
    case Findings = 'findings';
    case Events = 'events';
    case LoginSecurity = 'login_security';

    /** Whether this report is bounded by a date range. */
    public function usesPeriod(): bool
    {
        return self::CurrentSecurity !== $this && self::Scan !== $this;
    }

    public function labelKey(): string
    {
        return $this->value;
    }
}
