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

use Contao\BackendUser;
use Psr\Log\LoggerInterface;
use Scheb\TwoFactorBundle\Security\Authentication\Token\TwoFactorTokenInterface;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Security\Core\Exception\UserNotFoundException;
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\UserBadge;
use Symfony\Component\Security\Http\Event\LoginFailureEvent;
use Symfony\Component\Security\Http\Event\LoginSuccessEvent;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Security\BackendUserLookup;
use Vtinnovations\ContaoSecuritySuite\Protection\SourceReputationRepository;
use Vtinnovations\ContaoSecuritySuite\Protection\SecurityNotificationService;
use Vtinnovations\ContaoSecuritySuite\Protection\DistributedAttackDetector;
use Vtinnovations\ContaoSecuritySuite\Enum\EventType;

/**
 * Records Contao BACKEND authentication activity via Symfony's standard
 * security events. Frontend-member logins (a different firewall) are ignored.
 *
 * Contao core is not modified and authentication is not overridden: this only
 * observes. It also fails completely safe — a database problem here must never
 * prevent a legitimate login, so every path is wrapped and only logged.
 *
 * What is stored: attempted username, resolved backend-user id (if any),
 * whether the target exists / is an administrator, source IP, user agent,
 * route and outcome. The submitted password is never read or stored.
 */
#[AsEventListener(event: LoginSuccessEvent::class, method: 'onLoginSuccess')]
#[AsEventListener(event: LoginFailureEvent::class, method: 'onLoginFailure')]
final class BackendLoginListener
{
    private const BACKEND_FIREWALL = 'contao_backend';

    public function __construct(
        private readonly SecurityEventRepository $events,
        private readonly BackendUserLookup $userLookup,
        private readonly ?LoggerInterface $logger = null,
        private readonly ?SourceReputationRepository $reputation = null,
        private readonly ?SecurityNotificationService $notifications = null,
        private readonly ?DistributedAttackDetector $distributed = null,
    ) {
    }

    public function onLoginSuccess(LoginSuccessEvent $event): void
    {
        try {
            if (self::BACKEND_FIREWALL !== $event->getFirewallName()) {
                return;
            }

            // A user with 2FA produces a first success event with a still-pending
            // two-factor token; the real login is the later, fully authenticated
            // one. Record once, on completion.
            if ($event->getAuthenticatedToken() instanceof TwoFactorTokenInterface) {
                return;
            }

            $user = $event->getUser();

            if (!$user instanceof BackendUser) {
                return;
            }

            $request = $event->getRequest();
            $this->distributed?->observeSuccessfulLogin($request->getClientIp(), (string) $user->username);
            $ip = $request->getClientIp();
            $profile = null !== $ip ? $this->reputation?->find($ip) : null;
            if (null !== $profile && $profile->riskScore >= 50) {
                $this->notifications?->notify(EventType::LoginSucceeded, $ip, 'Successful backend login after attack activity', 'A backend login succeeded from a source with a high recent local attack-reputation score. Review Login Security and Active Protection.');
            }

            $this->events->recordSuccessfulBackendLogin(
                username: (string) $user->username,
                userId: (int) $user->id,
                isAdmin: (bool) $user->admin,
                ip: $ip,
                userAgent: $request->headers->get('User-Agent'),
                context: $this->context($request),
            );
        } catch (\Throwable $e) {
            $this->fail('onLoginSuccess', $e);
        }
    }

    public function onLoginFailure(LoginFailureEvent $event): void
    {
        try {
            if (self::BACKEND_FIREWALL !== $event->getFirewallName()) {
                return;
            }

            $request = $event->getRequest();
            $username = $this->attemptedUsername($event);
            $info = $this->userLookup->resolve($username);

            $this->events->recordFailedBackendLogin(
                username: '' !== $info->username ? $info->username : null,
                userId: $info->id,
                targetExists: $info->exists,
                targetIsAdmin: $info->isAdmin,
                ip: $request->getClientIp(),
                userAgent: $request->headers->get('User-Agent'),
                context: $this->context($request),
            );
        } catch (\Throwable $e) {
            $this->fail('onLoginFailure', $e);
        }
    }

    private function attemptedUsername(LoginFailureEvent $event): ?string
    {
        $passport = $event->getPassport();

        if (null !== $passport && $passport->hasBadge(UserBadge::class)) {
            $badge = $passport->getBadge(UserBadge::class);

            if ($badge instanceof UserBadge && '' !== $badge->getUserIdentifier()) {
                return $badge->getUserIdentifier();
            }
        }

        $exception = $event->getException();

        if ($exception instanceof UserNotFoundException && null !== $exception->getUserIdentifier()) {
            return $exception->getUserIdentifier();
        }

        // Contao's backend login form submits the identifier as "username".
        $formValue = $event->getRequest()->request->get('username');

        return \is_string($formValue) && '' !== $formValue ? $formValue : null;
    }

    private function context(Request $request): ?string
    {
        $route = $request->attributes->get('_route');

        return \is_string($route) && '' !== $route ? mb_substr($route, 0, 128) : self::BACKEND_FIREWALL;
    }

    private function fail(string $operation, \Throwable $e): void
    {
        $this->logger?->warning('Security Suite login listener failed; login was not affected.', [
            'operation' => $operation,
            'exception' => $e::class,
            'message' => $e->getMessage(),
        ]);
    }
}
