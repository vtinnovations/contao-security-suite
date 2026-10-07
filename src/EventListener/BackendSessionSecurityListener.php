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
use Contao\CoreBundle\Routing\ScopeMatcher;
use Psr\Log\LoggerInterface;
use Symfony\Bundle\SecurityBundle\Security;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\Security\Http\Event\LoginSuccessEvent;
use Symfony\Component\Security\Http\Event\LogoutEvent;
use Vtinnovations\ContaoSecuritySuite\Enum\EventType;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Protection\AdaptiveChallengeService;
use Vtinnovations\ContaoSecuritySuite\Protection\BackendSessionRepository;
use Vtinnovations\ContaoSecuritySuite\Protection\ClientIpResolver;
use Vtinnovations\ContaoSecuritySuite\Protection\ReputationScorer;
use Vtinnovations\ContaoSecuritySuite\Protection\SessionRiskScorer;
use Vtinnovations\ContaoSecuritySuite\Protection\SourceReputationRepository;
use Vtinnovations\ContaoSecuritySuite\Protection\ProtectionGate;
use Vtinnovations\ContaoSecuritySuite\Protection\SecurityNotificationService;
use Vtinnovations\ContaoSecuritySuite\Protection\DistributedAttackDetector;

final class BackendSessionSecurityListener
{
    public function __construct(
        private readonly ScopeMatcher $scopeMatcher,
        private readonly Security $security,
        private readonly BackendSessionRepository $sessions,
        private readonly SourceReputationRepository $reputation,
        private readonly SessionRiskScorer $risk,
        private readonly AdaptiveChallengeService $challenge,
        private readonly SecurityEventRepository $events,
        private readonly ProtectionGate $gate,
        private readonly string $secret,
        private readonly ?SecurityNotificationService $notifications = null,
        private readonly ?LoggerInterface $logger = null,
        private readonly ?DistributedAttackDetector $distributed = null,
    ) {
    }

    public function onLoginSuccess(LoginSuccessEvent $event): void
    {
        // Session security is part of Active Protection: unlicensed and Free installations record and enforce nothing.
        if (!$this->gate->proLicensed()) return;

        try {
            if ('contao_backend' !== $event->getFirewallName() || !$event->getUser() instanceof BackendUser || $event->getAuthenticatedToken() instanceof \Scheb\TwoFactorBundle\Security\Authentication\Token\TwoFactorTokenInterface) return;
            $request = $event->getRequest();
            if (!$request->hasSession()) return;
            $user = $event->getUser();
            $ip = ClientIpResolver::canonicalise($request->getClientIp()) ?? '';
            $profile = '' !== $ip ? $this->reputation->find($ip) : null;
            $challengePassed = $this->challenge->consumePass($request);
            $challengeRequired = $this->challenge->shouldChallenge($request) || $challengePassed;
            $hash = $this->hashSession($request->getSession()->getId());
            $score = $this->risk->score($profile, $challengePassed, false, false, $this->sessions->countActiveForUser((int) $user->id), $this->gate->attackModeActive());
            $duringDistributedAttack = $this->distributed?->accountAttackActive((string) $user->username) ?? false;
            $score = $duringDistributedAttack ? min(100, $score + 40) : $score;
            $this->sessions->create((int) $user->id, (string) $user->username, $hash, $ip, $this->fingerprint($request->headers->get('User-Agent')), $challengeRequired, $challengePassed, $score, $duringDistributedAttack ? 'Successful login during an active distributed attack' : ($score >= 40 ? 'Successful login followed recent security activity' : null));
            $this->events->recordProtectionEvent(EventType::SessionStarted, $score >= 40 ? Severity::High : Severity::Info, $ip, (string) $user->username, 'Backend session started', ['riskScore' => $score, 'challengePassed' => $challengePassed ? '1' : '0']);
            if ($score >= 40) {
                $this->events->recordProtectionEvent(EventType::SessionAnomalyDetected, Severity::High, $ip, (string) $user->username, 'Suspicious backend session activity', ['riskScore' => $score, 'reason' => 'Successful login after recent security activity']);
                $this->notifications?->notify(EventType::SessionAnomalyDetected, $ip, 'Suspicious backend session', 'A backend session showed unusual activity after recent security signals. Review Active Protection; this is not proof of account compromise.');
            }
        } catch (\Throwable $e) {
            $this->logger?->warning('Security Suite backend session start recording failed.', ['message' => $e->getMessage()]);
        }
    }

    public function onLogout(LogoutEvent $event): void
    {
        if (!$this->gate->proLicensed()) return;

        try {
            if (!$event->getToken()?->getUser() instanceof BackendUser || !$event->getRequest()->hasSession()) return;
            $this->sessions->terminate($this->sessions->findByHash($this->hashSession($event->getRequest()->getSession()->getId()))?->id ?? 0, 'logout', 'Normal backend logout');
        } catch (\Throwable $e) { $this->logger?->debug('Security Suite backend logout tracking failed.', ['message' => $e->getMessage()]); }
    }

    public function onKernelRequest(RequestEvent $event): void
    {
        if (!$event->isMainRequest() || !$this->isBackend($event->getRequest())) return;
        if (!$this->gate->proLicensed()) return;
        try {
            $user = $this->security->getUser();
            $request = $event->getRequest();
            if (!$user instanceof BackendUser || !$request->hasSession()) return;
            $hash = $this->hashSession($request->getSession()->getId());
            $ip = ClientIpResolver::canonicalise($request->getClientIp()) ?? '';
            $fingerprint = $this->fingerprint($request->headers->get('User-Agent'));
            $record = $this->sessions->findByHash($hash);
            if (null === $record) {
                $profile = '' !== $ip ? $this->reputation->find($ip) : null;
                $score = $this->risk->score($profile, false, false, false, $this->sessions->countActiveForUser((int) $user->id), $this->gate->attackModeActive());
                $this->sessions->create((int) $user->id, (string) $user->username, $hash, $ip, $fingerprint, false, false, $score);
                return;
            }
            if (!$record->active) {
                $this->security->logout(false);
                $event->setResponse(new Response('Your backend session is no longer active.', Response::HTTP_UNAUTHORIZED, ['Cache-Control' => 'no-store']));
                return;
            }
            $profile = '' !== $ip ? $this->reputation->find($ip) : null;
            $ipChanged = '' !== $record->ip && $record->ip !== $ip;
            $fingerprintChanged = '' !== $record->userAgentHash && $record->userAgentHash !== $fingerprint;
            $score = $this->risk->score($profile, $record->challengePassed, $ipChanged, $fingerprintChanged, $this->sessions->countActiveForUser($record->userId), $this->gate->attackModeActive());
            $suspicious = $score >= 40 || ($ipChanged && $fingerprintChanged && null !== $profile && $profile->decayedScore(time()) >= 40);
            $reason = $suspicious ? ($ipChanged && $fingerprintChanged ? 'Source and browser fingerprint changed with elevated source risk' : 'Unusual backend session activity') : null;
            $updated = $this->sessions->touch($hash, $ip, $fingerprint, $score, $suspicious, $reason);
            if ($suspicious && (null === $updated || !$record->suspicious)) {
                $this->events->recordProtectionEvent(EventType::SessionAnomalyDetected, Severity::High, $ip, $record->username, 'Suspicious backend session activity', ['riskScore' => $score, 'ipChanged' => $ipChanged ? '1' : '0', 'fingerprintChanged' => $fingerprintChanged ? '1' : '0']);
                $this->notifications?->notify(EventType::SessionAnomalyDetected, $ip, 'Suspicious backend session', 'A backend session changed in a way that raised its deterministic risk score. Review Active Sessions; this is not proof of account compromise.');
            }
        } catch (\Throwable $e) { $this->logger?->warning('Security Suite backend session monitoring failed open.', ['message' => $e->getMessage()]); }
    }

    public function hashSession(string $sessionId): string
    {
        return hash_hmac('sha256', $sessionId, $this->secret);
    }

    private function fingerprint(?string $userAgent): string
    {
        return hash_hmac('sha256', mb_substr($userAgent ?? '', 0, 255), $this->secret);
    }

    private function isBackend(\Symfony\Component\HttpFoundation\Request $request): bool
    {
        try { return $this->scopeMatcher->isBackendRequest($request); } catch (\Throwable) { return str_starts_with($request->getPathInfo(), '/contao'); }
    }
}
