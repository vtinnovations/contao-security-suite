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

namespace Vtinnovations\ContaoSecuritySuite\Dashboard;

use Vtinnovations\ContaoSecuritySuite\Model\SiteScope;
use Vtinnovations\ContaoSecuritySuite\Site\RootPageInspector;

/**
 * The selectable website roots for the dashboard's site selector, derived from
 * real Contao website roots.
 *
 * Per-root security scoring is not implemented in this stage, so every root's
 * score is null and the dashboard always shows the installation-wide posture.
 * The architecture is here so a later stage can attach per-root data without a
 * dashboard rewrite.
 */
final class SecuritySuiteSites
{
    public const ALL = 'all';

    public function __construct(private readonly RootPageInspector $roots)
    {
    }

    /**
     * @return list<SiteScope>
     */
    public function sites(): array
    {
        $sites = [new SiteScope(self::ALL, 'All websites', null, true)];

        foreach ($this->roots->roots() as $root) {
            $sites[] = new SiteScope('root-'.$root->id, $root->label(), null, false);
        }

        return $sites;
    }

    public function resolve(?string $id): SiteScope
    {
        $sites = $this->sites();

        foreach ($sites as $site) {
            if (null !== $id && $site->id === $id) {
                return $site;
            }
        }

        return $sites[0];
    }
}
