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

namespace Vtinnovations\ContaoSecuritySuite\EventListener;

use Contao\CoreBundle\Routing\ScopeMatcher;
use Symfony\Component\HttpKernel\Event\RequestEvent;

/**
 * Registers the small navigation-icon stylesheet on backend HTML requests.
 *
 * The heavy dashboard stylesheet and script are attached per-module through the
 * BE_MOD `stylesheet` / `javascript` keys; only the handful of navigation icons
 * need to be present on every backend page, and this keeps that decision out of
 * the always-loaded config.php.
 */
final class BackendAssetsListener
{
    private const NAV_STYLESHEET = 'bundles/vtinnovationscontaosecuritysuite/css/backend-nav.css';

    public function __construct(private readonly ScopeMatcher $scopeMatcher)
    {
    }

    public function __invoke(RequestEvent $event): void
    {
        if (!$this->scopeMatcher->isBackendMainRequest($event)) {
            return;
        }

        $GLOBALS['TL_CSS']['contao_security_suite_nav'] = self::NAV_STYLESHEET;
    }
}
