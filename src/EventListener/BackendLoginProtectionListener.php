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
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\Security\Http\Event\LoginFailureEvent;
use Symfony\Contracts\Translation\TranslatorInterface;
use Vtinnovations\ContaoSecuritySuite\Protection\ClientIpResolver;
use Vtinnovations\ContaoSecuritySuite\Protection\ProtectionGate;
use Vtinnovations\ContaoSecuritySuite\Protection\BackendLockdownService;

/**
 * Active Protection for the Contao BACKEND login (#4, #11).
 *
 *  - kernel.request (priority 9, i.e. before Symfony's firewall at priority 8):
 *    for EVERY backend request (login form GET included) a standing manual / automatic block is
 *    enforced; for a backend-login POST, resolve the source IP safely and ask the
 *    {@see ProtectionGate}. A blocked / rate-limited source gets an immediate
 *    HTTP 429 with Retry-After and a generic body — Contao's authenticator is
 *    never reached, so almost no application time is spent (#8, #37).
 *  - LoginFailureEvent (priority -16, i.e. after {@see BackendLoginListener}
 *    has recorded the failed attempt): escalate — the attempt that crosses a
 *    threshold blocks the source, so the very next request is rejected cheaply.
 *
 * The trigger condition is exactly Contao's own
 * {@see \Contao\CoreBundle\Security\Authenticator\ContaoLoginAuthenticator::supports()}
 * (POST + `FORM_SUBMIT` matching `tl_login`), restricted to the backend scope —
 * no route name is guessed, and no frontend request is ever touched.
 *
 * Fail-safe: any error here allows the request. A protection fault must never
 * lock out a real administrator.
 */
final class BackendLoginProtectionListener
{
    private const RESTRICTED_MESSAGE = 'Access to the backend login is temporarily restricted.';
    private const DEFAULT_MESSAGE = 'Too many login attempts. Please try again later.';

    public function __construct(
        private readonly ProtectionGate $gate,
        private readonly ScopeMatcher $scopeMatcher,
        private readonly TranslatorInterface $translator,
        private readonly ?BackendLockdownService $lockdown = null,
        private readonly ?LoggerInterface $logger = null,
        private readonly ?ClientIpResolver $clientIp = null,
    ) {
    }

    public function onKernelRequest(RequestEvent $event): void
    {
        if (!$event->isMainRequest()) {
            return;
        }

        $request = $event->getRequest();

        // The whole BACKEND surface is in scope — never a frontend request. A blocked source must not
        // even be served the login form (GET), let alone be allowed to submit it (POST).
        if (!$this->isBackendRequest($request)) {
            return;
        }

        try {
            $ip = ($this->clientIp ?? new ClientIpResolver())->resolve($request);

            if (null !== $this->lockdown && $this->isBackendLoginRequest($request) && $this->lockdown->rejectsLogin($request)) {
                $event->setResponse(new Response('Access to the backend login is temporarily restricted.', Response::HTTP_FORBIDDEN, ['Content-Type' => 'text/plain; charset=UTF-8', 'Cache-Control' => 'no-store']));
                return;
            }

            // A login submission additionally runs the (bounded) detection; every other backend
            // request only consults the standing blocks.
            $decision = $this->isBackendLoginAttempt($request)
                ? $this->gate->preAuthDecision($ip, $this->attemptedUsername($request))
                : $this->gate->standingBlockDecision($ip);

            if ($decision->allowed) {
                return;
            }

            $event->setResponse($this->rejectionResponse($decision->retryAfter, $decision->blocked));
        } catch (\Throwable $e) {
            $this->logger?->warning('Security Suite backend-login protection failed open.', ['message' => $e->getMessage()]);
        }
    }

    public function onLoginFailure(LoginFailureEvent $event): void
    {
        try {
            if ('contao_backend' !== $event->getFirewallName()) {
                return;
            }

            $request = $event->getRequest();
            $ip = ($this->clientIp ?? new ClientIpResolver())->resolve($request);
            $username = $request->request->get('username');
            $username = \is_string($username) && '' !== $username ? mb_substr($username, 0, 128) : null;

            $this->gate->assessAfterFailure($ip, $username);
        } catch (\Throwable $e) {
            $this->logger?->warning('Security Suite post-failure protection failed.', ['message' => $e->getMessage()]);
        }
    }

    private function isBackendLoginAttempt(Request $request): bool
    {
        if (!$request->isMethod('POST')) {
            return false;
        }

        $formSubmit = $request->request->get('FORM_SUBMIT');

        if (!\is_string($formSubmit) || 1 !== preg_match('/^tl_login(_\d+)?$/', $formSubmit)) {
            return false;
        }

        return $this->isBackendRequest($request);
    }

    private function attemptedUsername(Request $request): ?string
    {
        $value = $request->request->get('username');

        return \is_string($value) && '' !== trim($value) ? mb_substr($value, 0, 128) : null;
    }

    private function isBackendLoginRequest(Request $request): bool
    {
        if ('contao_backend_login' === $request->attributes->get('_route')) {
            return true;
        }

        return $request->isMethod('POST') && 1 === preg_match('/^tl_login(_\d+)?$/', (string) $request->request->get('FORM_SUBMIT'));
    }

    private function isBackendRequest(Request $request): bool
    {
        try {
            return $this->scopeMatcher->isBackendRequest($request);
        } catch (\Throwable) {
            // Fall back to the path prefix so a scope-matcher hiccup does not disable protection.
            return str_starts_with($request->getPathInfo(), '/contao');
        }
    }

    private function rejectionResponse(int $retryAfter, bool $standingBlock = false): Response
    {
        // Generic on purpose: no username, threshold, rule or reason is ever disclosed.
        $key = $standingBlock ? 'MSC.securitySuite.protection.accessRestricted' : 'MSC.securitySuite.protection.tooManyAttempts';
        $fallback = $standingBlock ? self::RESTRICTED_MESSAGE : self::DEFAULT_MESSAGE;
        $message = $this->translator->trans($key, [], 'contao_default');

        if ('' === $message || $key === $message) {
            $message = $fallback;
        }

        $response = new Response($message, Response::HTTP_TOO_MANY_REQUESTS, ['Content-Type' => 'text/plain; charset=UTF-8']);

        if ($retryAfter > 0) {
            $response->headers->set('Retry-After', (string) $retryAfter);
        }

        $response->headers->set('Cache-Control', 'no-store');

        return $response;
    }
}
