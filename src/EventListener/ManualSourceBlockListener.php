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

use Psr\Log\LoggerInterface;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Contracts\Translation\TranslatorInterface;
use Vtinnovations\ContaoSecuritySuite\Protection\ClientIpResolver;
use Vtinnovations\ContaoSecuritySuite\Protection\ProtectionGate;

/**
 * The one global enforcement point for a MANUAL source block.
 *
 * It runs first on every main request — frontend, backend login, authenticated backend, Security
 * Suite routes, anything Contao serves — before routing, the firewall or any other listener, resolves
 * the visitor with the shared {@see ClientIpResolver} and asks {@see ProtectionGate::manualBlockFor()}.
 * A match is answered with a bare 403 and no redirect; the request never reaches a controller, so
 * an authenticated session or an administrator account gives no way round it.
 *
 * It deliberately consults nothing but the block: not the automatic-protection switch, Attack Mode,
 * reputation, trust or scope. Automatic blocks keep their own handling in the other listeners.
 * Fail-safe: a fault allows the request, so a protection error cannot lock out the site.
 */
final class ManualSourceBlockListener
{
    private const FALLBACK = 'Access denied.';

    public function __construct(
        private readonly ProtectionGate $gate,
        private readonly ClientIpResolver $resolver,
        private readonly ?TranslatorInterface $translator = null,
        private readonly ?LoggerInterface $logger = null,
    ) {
    }

    public function onKernelRequest(RequestEvent $event): void
    {
        if (!$event->isMainRequest()) {
            return;
        }

        try {
            $ip = $this->resolver->resolve($event->getRequest());
            $block = $this->gate->manualBlockFor($ip);

            // Bounded, debug-level evidence of the decision; dropped by a production log level.
            $this->logger?->debug('Security Suite manual-block check.', [
                'source' => $ip,
                'manual_match' => null !== $block ? 'yes' : 'no',
                'decision' => null !== $block ? 'deny' : 'allow',
            ]);

            if (null === $block) {
                return;
            }

            $message = $this->translator?->trans('MSC.securitySuite.protection.accessDenied', [], 'contao_default');

            $event->setResponse(new Response(
                '' === (string) $message || 'MSC.securitySuite.protection.accessDenied' === $message ? self::FALLBACK : $message,
                Response::HTTP_FORBIDDEN,
                ['Content-Type' => 'text/plain; charset=UTF-8', 'Cache-Control' => 'no-store'],
            ));
        } catch (\Throwable $e) {
            $this->logger?->warning('Security Suite manual-block listener failed open.', ['message' => $e->getMessage()]);
        }
    }
}
