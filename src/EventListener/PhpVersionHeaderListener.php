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

use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Vtinnovations\ContaoSecuritySuite\Settings\SecuritySuiteSettings;

/**
 * Removes PHP's `X-Powered-By` version header from every response while the Security Suite
 * setting "Hide the PHP version header" is on.
 *
 * `expose_php` is a PHP_INI_SYSTEM directive: no project-local file can change it. What a
 * visitor can actually observe is the header, and `header_remove()` takes it off before the
 * response is sent. It runs last and fails completely silently — it must never break a page.
 */
final class PhpVersionHeaderListener
{
    public function __construct(private readonly SecuritySuiteSettings $settings, private readonly ?\Vtinnovations\ContaoSecuritySuite\Edition\EntitlementPolicy $entitlement = null)
    {
    }

    public function __invoke(ResponseEvent $event): void
    {
        try {
            if (!$event->isMainRequest() || !$this->settings->hidePhpVersionHeader() || (null !== $this->entitlement && !$this->entitlement->isPro())) {
                return;
            }

            $event->getResponse()->headers->remove('X-Powered-By');

            if (!headers_sent()) {
                header_remove('X-Powered-By');
            }
        } catch (\Throwable) {
            // never break a response over a cosmetic header
        }
    }
}
