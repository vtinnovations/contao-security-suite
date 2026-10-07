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
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Contracts\Translation\TranslatorInterface;
use Vtinnovations\ContaoSecuritySuite\Protection\StageTwoRequestProtection;

/** Application-level boundary for selected hostile paths, actions and uploads. */
final class StageTwoRequestListener
{
    public function __construct(
        private readonly StageTwoRequestProtection $protection,
        private readonly ?LoggerInterface $logger = null,
        private readonly ?TranslatorInterface $translator = null,
    ) {}

    public function onKernelRequest(RequestEvent $event): void
    {
        if (!$event->isMainRequest()) { return; }
        // Stage 1 owns an already-created response for a standing backend block.
        // Never replace its 429 with a Stage-2 generic response.
        if ($event->hasResponse()) { return; }
        $request = $event->getRequest();
        try {
            $decision = $this->protection->evaluate($request);
            if ($decision->isAllowed()) { return; }
            $headers = ['Cache-Control' => 'no-store', 'Content-Type' => 'text/plain; charset=UTF-8'];
            if ($decision->retryAfter > 0) { $headers['Retry-After'] = (string) $decision->retryAfter; }
            // Generic bodies do not confirm which signature matched or whether
            // a username/email exists. There is no redirect to the backend.
            $body = match (true) {
                'manual_source_blocked' === $decision->reason => $this->translator?->trans('MSC.securitySuite.protection.accessDenied', [], 'contao_default') ?: 'Access denied.',
                429 === $decision->status => 'Too many requests. Please try again later.',
                'dangerous_upload_blocked' === $decision->reason => 'The uploaded file was rejected.',
                default => 'Not found.',
            };
            $event->setResponse(new Response($body, $decision->status ?: 404, $headers));
        } catch (\Throwable $e) {
            $this->logger?->warning('Security Suite Stage 2 request check failed open.', ['message' => $e->getMessage()]);
        }
    }
}
