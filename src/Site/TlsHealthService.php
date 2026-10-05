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

use Vtinnovations\ContaoSecuritySuite\Csp\SiteRootProvider;

final class TlsHealthService
{
    public function __construct(private readonly SiteRootProvider $roots, private readonly TlsProbeInterface $probe)
    {
    }

    /** @return list<TlsProbeResult> */
    public function results(): array
    {
        $out = [];
        foreach ($this->roots->roots() as $root) {
            if ('' !== trim($root->dns)) {
                $out[] = $this->probe->probe($root->dns);
            }
        }

        return array_slice($out, 0, 10);
    }
}
