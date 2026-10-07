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

use Contao\CoreBundle\Routing\ScopeMatcher;
use Symfony\Bundle\SecurityBundle\Security;
use Symfony\Component\HttpFoundation\Request;
use Vtinnovations\ContaoSecuritySuite\Edition\EntitlementPolicy;
use Vtinnovations\ContaoSecuritySuite\Enum\EventType;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Settings\SecuritySuiteSettings;
use Vtinnovations\ContaoSecuritySuite\Settings\SettingSchema;

/**
 * Cheap, deterministic request decision layer for Stage 2. It delegates actual
 * standing-block creation to the existing IpBlockRepository so Stage 1 and
 * Stage 2 share one enforcement/escalation path.
 */
final class StageTwoRequestProtection
{
    public function __construct(
        private readonly SecuritySuiteSettings $settings,
        private readonly ProtectionGate $gate,
        private readonly ScopeMatcher $scopeMatcher,
        private readonly ProbeSignatureCatalog $probes,
        private readonly SourceReputationRepository $reputation,
        private readonly RequestAbuseRepository $windows,
        private readonly DangerousUploadInspector $uploads,
        private readonly SecurityEventRepository $events,
        private readonly EntitlementPolicy $entitlement,
        private readonly ?Security $security = null,
        private readonly ?SecurityNotificationService $notifications = null,
        private readonly ?DistributedAttackDetector $distributed = null,
        private readonly ?ClientIpResolver $clientIp = null,
    ) {}

    public function evaluate(Request $request): RequestDecision
    {
        $ip = ($this->clientIp ?? new ClientIpResolver())->resolve($request);
        if (null === $ip) { return RequestDecision::allow(); }

        // An explicit administrator block is application-global. Check it before
        // the automatic Stage-2 switch so it also holds while detection is off.
        // Automatic standing blocks continue through the existing Stage-2 scope.
        $standing = $this->gate->standingBlockDecision($ip);
        if (!$standing->allowed && $standing->manual) {
            return RequestDecision::reject('manual_source_blocked', 0, 403, ['blockId' => $standing->blockId]);
        }

        if (!$this->entitlement->isPro() || !(bool) $this->settings->get(SettingSchema::PROTECTION_ENABLED)) { return RequestDecision::allow(); }

        // Stage 2 shares Stage 1's standing-block authority for automatic
        // blocks too. The gate deliberately lets trusted sources bypass them.
        if (!$standing->allowed) {
            return RequestDecision::throttle('standing_block', 100, $standing->retryAfter, ['blockId' => $standing->blockId]);
        }
        if ($this->gate->isTrusted($ip)) { return RequestDecision::allow(); }

        $path = $request->getPathInfo();
        $signature = $this->probes->match($path);
        if (null !== $signature) {
            $distributed = $this->distributed?->observeRoute($ip, $signature);
            if (null !== $distributed && $distributed->isActive()) {
                return RequestDecision::reject('distributed_route_attack', 100, 404, ['campaign' => $distributed->type]);
            }
            $profile = $this->reputation->observe($ip, 'path_probe', ReputationScorer::PATH_PROBE + ('dotenv' === $signature ? 3 : 0), 'Suspicious path probe: '.$signature, null, $signature);
            $this->events->recordProtectionEvent(EventType::MaliciousPathProbe, Severity::Warning, $ip, null, 'Malicious path probe observed', ['signature' => $signature, 'path' => mb_substr($path, 0, 160)]);
            if (null !== $profile && (new ReputationScorer())->highConfidence($profile, $this->gate->attackModeActive())) {
                $this->events->recordProtectionEvent(EventType::ProbeAttackDetected, Severity::High, $ip, null, 'High-confidence path-probing attack detected', ['signatures' => $profile->distinctProbeSignatures()]);
                $this->notifications?->notify(EventType::ProbeAttackDetected, $ip, 'High-confidence path-probing attack detected', 'A source generated repeated requests for known malicious paths. The application returned a generic rejection. Review Active Protection for the source history.');
                $block = $this->autoBlock($ip, IpBlockRecord::RULE_PATH_PROBE, 'Repeated malicious path probing', $profile->pathProbes);
                if (null !== $block) { return RequestDecision::reject('probe_attack_detected', $profile->riskScore, 404, ['blocked' => true]); }
                return RequestDecision::reject('probe_attack_detected', $profile->riskScore, 404);
            }
            if ($this->settings->sensitivePathProtectionEnabled()) {
                $this->events->recordProtectionEvent(EventType::SensitivePathDenied, Severity::Info, $ip, null, 'Sensitive path denied at application level', ['signature' => $signature]);
                return RequestDecision::reject('sensitive_path_denied', $profile?->riskScore ?? 0, 404, ['signature' => $signature]);
            }
            return RequestDecision::observe('malicious_path_probe', $profile?->riskScore ?? 0, ['signature' => $signature]);
        }

        $action = $this->frontendAction($request);
        if (null !== $action && (bool) $this->settings->get(SettingSchema::ABUSE_ENABLED)) {
            $cfg = $this->requestConfig();
            $limit = $cfg[$action] ?? 0;
            if ($limit > 0) {
                $distributed = $this->distributed?->observeRoute($ip, $action);
                if (null !== $distributed && $distributed->isActive()) {
                    return RequestDecision::throttle('distributed_route_attack', 100, $cfg['block'] * 60, ['campaign' => $distributed->type]);
                }
                $hits = $this->windows->hit($ip, $action, $cfg['window']);
                if ($hits > $limit) {
                    $profile = $this->reputation->observe($ip, 'frontend_abuse', ReputationScorer::FRONTEND_ABUSE, 'Frontend rate limit exceeded: '.$action);
                    $type = 'password_reset' === $action ? EventType::PasswordResetRateLimited : EventType::FrontendRateLimited;
                    $this->events->recordProtectionEvent($type, Severity::Warning, $ip, null, 'Frontend request rate limited', ['action' => $action]);
                    $this->notifications?->notify($type, $ip, 'Frontend request abuse rate-limited', 'A source exceeded the configured rate limit for a sensitive frontend action. Contao normal privacy-safe processing was not changed.');
                    if ($hits >= $limit * 2) { $this->autoBlock($ip, IpBlockRecord::RULE_FRONTEND_ABUSE, 'Repeated frontend request abuse: '.$action, $hits); }
                    return RequestDecision::throttle('frontend_rate_limited', $profile?->riskScore ?? ReputationScorer::FRONTEND_ABUSE, $cfg['block'] * 60, ['action' => $action]);
                }
            }
        }

        // A backend administrator may intentionally handle an unusual file in
        // Contao's file manager. Public uploads are always inspected; backend
        // uploads are inspected unless the firewall has authenticated ROLE_ADMIN.
        if ($request->files->count() > 0 && $this->shouldInspectUploads($request)) {
            foreach ($this->uploads->inspectAll($request->files->all()) as $assessment) {
                if (!$assessment->dangerous) { continue; }
                $profile = $this->reputation->observe($ip, 'dangerous_upload', ReputationScorer::DANGEROUS_UPLOAD, 'Dangerous upload blocked: '.$assessment->reason);
                $this->events->recordProtectionEvent(EventType::DangerousUploadBlocked, Severity::Critical, $ip, null, 'Dangerous upload blocked before storage', ['reason' => $assessment->reason, 'extension' => pathinfo($assessment->filename, PATHINFO_EXTENSION)]);
                $this->notifications?->notify(EventType::DangerousUploadBlocked, $ip, 'Dangerous upload blocked', 'A dangerous upload was rejected before it could be stored in a public or writable upload area.');
                return RequestDecision::reject('dangerous_upload_blocked', $profile?->riskScore ?? ReputationScorer::DANGEROUS_UPLOAD, 400);
            }
        }

        return RequestDecision::allow();
    }

    public function isBackend(Request $request): bool
    {
        try { return $this->scopeMatcher->isBackendRequest($request); } catch (\Throwable) { return str_starts_with($request->getPathInfo(), '/contao'); }
    }

    /** @return array{window:int,password_reset:int,frontend_login:int,registration:int,public_form:int,block:int} */
    private function requestConfig(): array
    {
        return [
            'window' => (int) $this->settings->get(SettingSchema::ABUSE_WINDOW_SECONDS),
            'password_reset' => (int) $this->settings->get(SettingSchema::ABUSE_PASSWORD_RESET_LIMIT),
            'frontend_login' => (int) $this->settings->get(SettingSchema::ABUSE_FRONTEND_LOGIN_LIMIT),
            'registration' => (int) $this->settings->get(SettingSchema::ABUSE_REGISTRATION_LIMIT),
            'public_form' => (int) $this->settings->get(SettingSchema::ABUSE_PUBLIC_FORM_LIMIT),
            'block' => (int) $this->settings->get(SettingSchema::ABUSE_BLOCK_MINUTES),
        ];
    }

    private function shouldInspectUploads(Request $request): bool
    {
        if (!$this->isBackend($request)) {
            return true;
        }

        try {
            return null === $this->security || !$this->security->isGranted('ROLE_ADMIN');
        } catch (\Throwable) {
            // Fail closed for a dangerous upload when the authentication context
            // cannot be established; ordinary requests remain fail-open below.
            return true;
        }
    }

    private function frontendAction(Request $request): ?string
    {
        if (!$request->isMethod('POST') || $this->isBackend($request)) { return null; }
        $form = (string) $request->request->get('FORM_SUBMIT', '');
        $route = strtolower((string) $request->attributes->get('_route', '').' '.$request->getPathInfo());
        if (str_starts_with($form, 'tl_lost_password_') || str_contains($route, 'password')) { return 'password_reset'; }
        if (str_starts_with($form, 'tl_login_')) { return 'frontend_login'; }
        if (str_starts_with($form, 'tl_registration_')) { return 'registration'; }
        if (str_starts_with($form, 'auto_form_') || str_starts_with($form, 'auto_')) { return 'public_form'; }
        return null;
    }

    private function autoBlock(string $ip, string $rule, string $reason, int $attempts): ?IpBlockRecord
    {
        $config = $this->gate->config();
        if (!$config->autoBlock) { return null; }
        $prior = $this->gate->priorAutoBlockCount($ip);
        $outcome = $this->gate->autoBlockStageTwo($ip, $rule, $reason, $attempts, $prior);
        if (null !== $outcome && $outcome->created) {
            $profile = $this->reputation->observe($ip, 'automatic_block', ReputationScorer::AUTOMATIC_BLOCK, $reason);
            if (null !== $profile) {
                $this->events->recordProtectionEvent(EventType::SourceReputationEscalated, Severity::High, $ip, null, 'Source reputation escalated by automatic block', ['rule' => $rule, 'riskScore' => $profile->riskScore]);
                if ((new ReputationScorer())->repeatOffender($profile)) {
                    $this->events->recordProtectionEvent(EventType::RepeatOffenderDetected, Severity::High, $ip, null, 'Repeat offender escalated by Active Protection', ['rule' => $rule]);
                    $this->notifications?->notify(EventType::RepeatOffenderDetected, $ip, 'Repeat offender escalated', 'A source with repeated hostile history reached the repeat-offender threshold. Review Active Protection.');
                }
            }
        }
        return $outcome?->record;
    }
}
