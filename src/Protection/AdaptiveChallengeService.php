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

namespace Vtinnovations\ContaoSecuritySuite\Protection;

use Psr\Log\LoggerInterface;
use Symfony\Component\HttpFoundation\Request;
use Vtinnovations\ContaoSecuritySuite\Edition\EntitlementPolicy;
use Vtinnovations\ContaoSecuritySuite\Enum\EventType;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Settings\SecuritySuiteSettings;
use Vtinnovations\ContaoSecuritySuite\Settings\SettingSchema;

final class AdaptiveChallengeService
{
    public const PURPOSE = 'backend_login';

    public function __construct(
        private readonly SecuritySuiteSettings $settings,
        private readonly EntitlementPolicy $entitlement,
        private readonly ProtectionGate $gate,
        private readonly SourceReputationRepository $reputation,
        private readonly RequestAbuseRepository $windows,
        private readonly SecurityEventRepository $events,
        private readonly ChallengeProviderInterface $provider,
        private readonly ?SecurityNotificationService $notifications = null,
        private readonly ?LoggerInterface $logger = null,
    ) {
    }

    public function shouldChallenge(Request $request): bool
    {
        if (!$this->available() || !$this->isBackendLogin($request)) {
            return false;
        }

        if ($request->hasSession() && $request->getSession()->has('_secsuite_challenge_pass')) {
            return false;
        }

        $ip = ClientIpResolver::canonicalise($request->getClientIp());
        if (null === $ip || $this->gate->isTrusted($ip)) {
            return false;
        }

        $profile = $this->reputation->find($ip);
        if (null === $profile) {
            return false;
        }

        $threshold = (int) $this->settings->get(SettingSchema::CHALLENGE_REPUTATION_THRESHOLD);
        if ($this->gate->attackModeActive()) {
            $threshold = max(10, (int) ceil($threshold / max(2, $this->gate->config()->attackModeFactor)));
        }

        return $profile->decayedScore(time()) >= $threshold
            || $profile->backendFailures > 0
            || $profile->pathProbes > 0
            || $profile->passwordSprays > 0;
    }

    public function begin(Request $request): ?ChallengePresentation
    {
        if (!$this->shouldChallenge($request) || !$this->provider->isConfigured()) {
            return null;
        }

        $this->events->recordProtectionEvent(EventType::ChallengeRequired, Severity::Info, ClientIpResolver::canonicalise($request->getClientIp()), null, 'Adaptive backend-login challenge required');

        return $this->provider->begin($request, self::PURPOSE);
    }

    public function verify(Request $request): ChallengeVerification
    {
        if (!$this->shouldChallenge($request)) {
            return ChallengeVerification::passed();
        }

        $verification = $this->provider->verify($request, self::PURPOSE);
        if ($verification->passed) {
            $this->events->recordProtectionEvent(EventType::ChallengePassed, Severity::Info, ClientIpResolver::canonicalise($request->getClientIp()), null, 'Adaptive backend-login challenge passed');

            return $verification;
        }

        $ip = ClientIpResolver::canonicalise($request->getClientIp());
        if (null !== $ip) {
            $hits = $this->windows->hit($ip, 'challenge_failure', 600);
            $this->reputation->observe($ip, 'challenge_failure', ReputationScorer::CHALLENGE_FAILURE, 'Adaptive backend-login challenge failed');
            $this->events->recordProtectionEvent(EventType::ChallengeFailed, Severity::Warning, $ip, null, 'Adaptive backend-login challenge failed');

            if ($hits >= 3 && $this->gate->config()->autoBlock) {
                $this->gate->autoBlockStageTwo($ip, IpBlockRecord::RULE_CHALLENGE_FAILURE, 'Repeated adaptive challenge failures', $hits, $this->gate->priorAutoBlockCount($ip));
                $this->notifications?->notify(EventType::ChallengeFailed, $ip, 'Repeated adaptive challenge failures', 'A source repeatedly failed the adaptive backend-login challenge and reached the existing protection escalation threshold.');

                return ChallengeVerification::failed(true);
            }
        }

        return $verification;
    }

    public function consumePass(Request $request): bool
    {
        return $this->provider instanceof LocalChallengeProvider
            && $this->provider->consumePass($request, self::PURPOSE);
    }

    public function providerName(): string
    {
        return $this->provider->providerName();
    }

    public function isBackendLogin(Request $request): bool
    {
        if ('contao_backend_login' === $request->attributes->get('_route')) {
            return true;
        }

        return $request->isMethod('POST') && preg_match('/^tl_login(_\d+)?$/', (string) $request->request->get('FORM_SUBMIT'));
    }

    private function available(): bool
    {
        try {
            return $this->entitlement->isPro() && (bool) $this->settings->get(SettingSchema::CHALLENGE_ENABLED);
        } catch (\Throwable $e) {
            $this->logger?->debug('Adaptive challenge unavailable.', ['message' => $e->getMessage()]);

            return false;
        }
    }
}
