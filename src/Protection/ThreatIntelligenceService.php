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

use Vtinnovations\ContaoSecuritySuite\Edition\EntitlementPolicy;
use Vtinnovations\ContaoSecuritySuite\Enum\EventType;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Settings\SecuritySuiteSettings;

final class ThreatIntelligenceService
{
    public function __construct(private readonly SecuritySuiteSettings $settings, private readonly EntitlementPolicy $entitlement, private readonly ThreatIntelligenceRepository $repository, private readonly AbuseIpDbThreatProvider $abuseIpDb, private readonly NullThreatIntelligenceProvider $null, private readonly SecurityEventRepository $events, private readonly SourceReputationRepository $reputation)
    {
    }

    public function provider(): ThreatIntelligenceProviderInterface
    {
        try { if ($this->entitlement->isPro() && $this->settings->threatIntelligenceEnabled() && 'abuseipdb' === $this->settings->threatIntelligenceProvider()) return $this->abuseIpDb; } catch (\Throwable) {}
        return $this->null;
    }

    public function schedule(string $ip): void
    {
        if (!$this->entitlement->isPro()) return;
        $provider = $this->provider();
        if ($provider->isConfigured() && false !== filter_var($ip, FILTER_VALIDATE_IP)) $this->repository->schedule($ip, $provider->providerName());
    }

    public function enrich(string $ip): ThreatIntelligenceResult
    {
        $provider = $this->provider();
        if (!$provider->isConfigured()) return new ThreatIntelligenceResult(false, $provider->providerName(), message: 'No configured threat-intelligence provider.');
        $result = $provider->enrich($ip);
        $this->repository->save($ip, $provider->providerName(), $result, $this->settings->threatIntelligenceTtlMinutes() * 60);
        if ($result->success && null !== $result->abuseConfidence && $result->abuseConfidence >= 50) {
            $weight = max(1, min(10, (int) round($result->abuseConfidence / 10)));
            $this->reputation->observe($ip, 'external_intelligence', $weight, 'External intelligence confidence: '.$result->abuseConfidence.'%', null);
        }
        $this->events->recordProtectionEvent($result->success ? EventType::ThreatIntelligenceEnriched : EventType::ThreatIntelligenceFailed, $result->success ? Severity::Info : Severity::Warning, $ip, null, $result->message, ['provider' => $provider->providerName()]);
        return $result;
    }

    public function processPending(int $limit = 20): int
    {
        // No paid enrichment from cron without a valid Pro licence.
        if (!$this->entitlement->isPro()) return 0;
        $count = 0; foreach ($this->repository->pending($limit) as $row) { $this->enrich($row->ip); ++$count; } return $count;
    }

    /** @return list<ThreatIntelligenceRecord> */
    public function forIps(array $ips): array { return $this->repository->forIps($ips); }
}
