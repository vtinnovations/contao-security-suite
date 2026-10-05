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
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Vtinnovations\ContaoSecuritySuite\Protection\AdaptiveChallengeService;

/** Adds a local challenge only to suspicious Contao backend login flows. */
final class AdaptiveChallengeListener
{
    public function __construct(private readonly AdaptiveChallengeService $challenge, private readonly ?LoggerInterface $logger = null)
    {
    }

    public function onKernelRequest(RequestEvent $event): void
    {
        if (!$event->isMainRequest()) return;
        $request = $event->getRequest();
        try {
            if (!$this->challenge->isBackendLogin($request)) return;
            if ($request->isMethod('GET')) {
                $presentation = $this->challenge->begin($request);
                if (null !== $presentation) $request->attributes->set('_secsuite_challenge_presentation', $presentation);
                return;
            }
            if (!$request->isMethod('POST')) return;
            $verification = $this->challenge->verify($request);
            if ($verification->passed) return;
            $event->setResponse(new Response($verification->blocked ? 'Too many requests. Please try again later.' : 'Additional verification is required.', $verification->blocked ? 429 : 403, ['Content-Type' => 'text/plain; charset=UTF-8', 'Cache-Control' => 'no-store']));
        } catch (\Throwable $e) {
            $this->logger?->warning('Security Suite adaptive challenge failed open.', ['message' => $e->getMessage()]);
        }
    }

    public function onKernelResponse(ResponseEvent $event): void
    {
        if (!$event->isMainRequest()) return;
        $presentation = $event->getRequest()->attributes->get('_secsuite_challenge_presentation');
        if (!$presentation instanceof \Vtinnovations\ContaoSecuritySuite\Protection\ChallengePresentation) return;
        $response = $event->getResponse();
        if ($response->getStatusCode() !== 200 || !str_contains(strtolower((string) $response->headers->get('Content-Type')), 'text/html')) return;
        $body = $response->getContent();
        if (false === $body || !str_contains(strtolower($body), '</form>')) return;
        $response->setContent(preg_replace('/<\/form>/i', $presentation->markup().'</form>', $body, 1) ?? $body);
    }
}
