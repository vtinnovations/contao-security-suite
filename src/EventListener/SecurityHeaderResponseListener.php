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
use Psr\Log\LoggerInterface;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Vtinnovations\ContaoSecuritySuite\Csp\SiteRoot;
use Vtinnovations\ContaoSecuritySuite\Csp\SiteRootProvider;
use Vtinnovations\ContaoSecuritySuite\Headers\HeaderConfigRepository;

/**
 * Injects the Security Suite's application-level security headers on frontend
 * responses, per website root.
 *
 *  - Runs late (priority -200) so it sees headers already added by Contao, the
 *    web server or another listener.
 *  - Only ever ADDS a header that is not already present — it never overwrites
 *    one, so a value set by Apache/nginx/Plesk/a proxy always wins.
 *  - Only frontend main requests, and only for a root the administrator has
 *    explicitly applied a configuration to (`managed`).
 *  - Fails completely silently: a problem here must never break a page render.
 */
final class SecurityHeaderResponseListener
{
    public function __construct(
        private readonly ScopeMatcher $scopeMatcher,
        private readonly HeaderConfigRepository $configs,
        private readonly SiteRootProvider $roots,
        private readonly ?LoggerInterface $logger = null,
    ) {
    }

    public function __invoke(ResponseEvent $event): void
    {
        try {
            if (!$this->scopeMatcher->isFrontendMainRequest($event)) {
                return;
            }

            if (!$this->configs->isAvailable()) {
                return;
            }

            $root = $this->resolveRoot($event->getRequest()->getHost());

            if (null === $root) {
                return;
            }

            $config = $this->configs->forPage($root->id);

            if (!$config->managed) {
                return;
            }

            $response = $event->getResponse();

            foreach ($config->policy->compile() as $name => $value) {
                if (!$response->headers->has($name)) {
                    $response->headers->set($name, $value);
                }
            }
        } catch (\Throwable $e) {
            $this->logger?->warning('Security Suite header listener failed and was skipped.', ['message' => $e->getMessage()]);
        }
    }

    private function resolveRoot(string $host): ?SiteRoot
    {
        $roots = $this->roots->roots();

        foreach ($roots as $root) {
            if ('' !== $root->dns && 0 === strcasecmp($root->dns, $host)) {
                return $root;
            }
        }

        // Single-site installs frequently leave the root's DNS field empty.
        if (1 === \count($roots) && '' === $roots[0]->dns) {
            return $roots[0];
        }

        return null;
    }
}
