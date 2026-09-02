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

use Vtinnovations\ContaoSecuritySuite\Model\DashboardData;
use Vtinnovations\ContaoSecuritySuite\Model\SiteScope;

/**
 * Produces the presentation-ready {@see DashboardData} for the backend
 * dashboard.
 *
 * Stage 1 ships exactly one implementation, {@see DemoDashboardDataProvider},
 * which returns structured sample data. Later stages replace it (or decorate it)
 * with an implementation backed by real scanners and monitors without touching
 * the backend module or the templates.
 */
interface DashboardDataProviderInterface
{
    /**
     * @param string|null $siteId selected website root, or null for "all websites"
     */
    public function getDashboardData(?string $siteId = null): DashboardData;

    /**
     * @return list<SiteScope>
     */
    public function getSites(): array;
}
