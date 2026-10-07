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

use Symfony\Component\HttpFoundation\RequestStack;
use Vtinnovations\ContaoSecuritySuite\Clock\Clock;
use Vtinnovations\ContaoSecuritySuite\Edition\EntitlementPolicy;
use Vtinnovations\ContaoSecuritySuite\Enum\EventType;
use Vtinnovations\ContaoSecuritySuite\Settings\SecuritySuiteSettings;
use Vtinnovations\ContaoSecuritySuite\Settings\SettingSchema;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;

/**
 * Composes the Active Protection view model from real block records and the
 * current protection configuration. Used by the Login Security module and the
 * Dashboard status line.
 */
final class ProtectionOverview
{
    public function __construct(
        private readonly ProtectionGate $gate,
        private readonly IpBlockRepository $blocks,
        private readonly IpMatcher $matcher,
        private readonly EntitlementPolicy $entitlement,
        private readonly RequestStack $requestStack,
        private readonly Clock $clock,
        private readonly SourceReputationRepository $reputation,
        private readonly SecurityEventRepository $events,
        private readonly SecuritySuiteSettings $settings,
        private readonly BackendLockdownService $lockdown,
        private readonly BackendSessionRepository $sessions,
        private readonly ?DistributedAttackDetector $distributed = null,
        private readonly ?ExternalEnforcementService $external = null,
        private readonly ?ThreatIntelligenceService $intelligence = null,
        private readonly ?ClientIpResolver $clientIp = null,
        private readonly ?ClientIpDiagnostics $diagnostics = null,
    ) {
    }

    public function build(): ProtectionView
    {
        $now = $this->clock->now();
        $config = $this->gate->config();
        $pro = $this->safePro();

        $active = $this->blocks->activeBlocks(200);
        $enforced = array_values(array_filter($active, static fn (IpBlockRecord $b): bool => $b->isEnforced($now->getTimestamp())));

        $request = $this->requestStack->getCurrentRequest();
        $currentSource = null === $request ? null : ($this->clientIp ?? new ClientIpResolver())->resolveDetails($request);
        $currentIp = $currentSource?->ip;
        $lockdown = $this->lockdown->state();
        $reputations = $this->reputation->recent(12);
        $ips = array_values(array_unique(array_map(static fn (SourceReputation $source): string => $source->ip, $reputations)));

        return new ProtectionView(
            pro: $pro,
            enabled: $pro && $config->enabled,
            autoBlock: $config->autoBlock,
            attackMode: $pro && $config->attackMode,
            trustedCount: \count($config->trustedSources),
            activeBlockCount: \count($enforced),
            blocksLast24h: $this->blocks->countCreatedSince($now->modify('-24 hours')),
            activeBlocks: $enforced,
            recentAutoBlocks: array_values(array_filter(
                $this->blocks->recentBlocks($now->modify('-7 days'), 20),
                static fn (IpBlockRecord $b): bool => 'auto' === $b->source,
            )),
            suspiciousSourceCount: \count($enforced),
            currentAdminIp: $currentIp,
            currentAdminIpTrusted: null !== $currentIp && $this->matcher->matchesAny($currentIp, $config->trustedSources),
            storeAvailable: $this->blocks->isAvailable(),
            reputations: $reputations,
            trustedSources: $config->trustedSources,
            attacksLast24h: $this->events->countTypeSince(EventType::ProbeAttackDetected, $now->modify('-24 hours')) + $this->events->countTypeSince(EventType::FrontendRateLimited, $now->modify('-24 hours')) + $this->events->countTypeSince(EventType::PasswordResetRateLimited, $now->modify('-24 hours')),
            probesLast24h: $this->events->countTypeSince(EventType::MaliciousPathProbe, $now->modify('-24 hours')),
            dangerousUploadsLast24h: $this->events->countTypeSince(EventType::DangerousUploadBlocked, $now->modify('-24 hours')),
            repeatOffenders: $this->reputation->countRiskySince($now->modify('-30 days'), 70),
            notificationsEnabled: $pro && (bool) $this->settings->get(SettingSchema::NOTIFICATIONS_ENABLED),
            lockdownActive: $pro && $lockdown->isActive($now->getTimestamp()),
            lockdownExpiresAt: $lockdown->expiresAt,
            activeSessions: $pro ? $this->sessions->active(50) : [],
            externalStatus: $pro ? ($this->external?->status() ?? []) : [],
            externalBlocks: $pro ? ($this->external?->forIps($ips) ?? []) : [],
            intelligence: $pro ? ($this->intelligence?->forIps($ips) ?? []) : [],
            distributedCampaigns: $pro ? ($this->distributed?->activeCampaigns(20) ?? []) : [],
            currentRequestSource: $currentSource,
            diagnostic: null !== $request ? $this->diagnostics?->inspect($request) : null,
        );
    }

    private function safePro(): bool
    {
        try {
            return $this->entitlement->isPro();
        } catch (\Throwable) {
            return false;
        }
    }
}
