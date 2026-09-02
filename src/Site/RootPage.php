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

namespace Vtinnovations\ContaoSecuritySuite\Site;

/**
 * The security-relevant configuration of one Contao website root (tl_page row
 * of type "root").
 */
final readonly class RootPage
{
    public function __construct(
        public int $id,
        public string $dns,
        public string $title,
        public bool $useSsl,
        public bool $cspEnabled,
        public bool $cspReportOnly,
        public bool $published,
        public string $csp = '',
        public bool $cspReportLog = false,
    ) {
    }

    public function label(): string
    {
        return '' !== $this->dns ? $this->dns : ('' !== $this->title ? $this->title : 'Root '.$this->id);
    }

    public function cspModeKey(): string
    {
        if (!$this->cspEnabled) {
            return 'off';
        }

        return $this->cspReportOnly ? 'reportOnly' : 'enforce';
    }
}
