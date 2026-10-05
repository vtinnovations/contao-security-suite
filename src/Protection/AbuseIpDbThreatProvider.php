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
use Symfony\Contracts\HttpClient\HttpClientInterface;
use Vtinnovations\ContaoSecuritySuite\Settings\SecuritySuiteSettings;

/** Optional AbuseIPDB enrichment. It is never called from the request hot path. */
final class AbuseIpDbThreatProvider implements ThreatIntelligenceProviderInterface
{
    public function __construct(private readonly SecuritySuiteSettings $settings, private readonly ?HttpClientInterface $httpClient = null, private readonly ?LoggerInterface $logger = null)
    {
    }

    public function isConfigured(): bool
    {
        return null !== $this->httpClient && '' !== $this->settings->abuseIpDbApiKey();
    }

    public function providerName(): string { return 'abuseipdb'; }

    public function enrich(string $ip): ThreatIntelligenceResult
    {
        if (!$this->isConfigured() || false === filter_var($ip, FILTER_VALIDATE_IP)) return new ThreatIntelligenceResult(false, $this->providerName(), message: 'AbuseIPDB is not configured or the source is invalid.');
        try {
            $response = $this->httpClient?->request('GET', 'https://api.abuseipdb.com/api/v2/check', [
                'timeout' => 4, 'max_duration' => 5, 'max_redirects' => 0,
                'headers' => ['Accept' => 'application/json', 'Key' => $this->settings->abuseIpDbApiKey()],
                'query' => ['ipAddress' => $ip, 'maxAgeInDays' => 90],
            ]);
            if (null === $response || $response->getStatusCode() < 200 || $response->getStatusCode() >= 300) return new ThreatIntelligenceResult(false, $this->providerName(), message: 'Threat-intelligence provider request failed.');
            $payload = $response->toArray(false);
            $data = is_array($payload['data'] ?? null) ? $payload['data'] : [];
            return new ThreatIntelligenceResult(true, $this->providerName(), isset($data['abuseConfidenceScore']) ? max(0, min(100, (int) $data['abuseConfidenceScore'])) : null, isset($data['asn']) ? (int) $data['asn'] : null, isset($data['isp']) ? mb_substr((string) $data['isp'], 0, 160) : null, isset($data['countryCode']) ? mb_substr((string) $data['countryCode'], 0, 8) : null, isset($data['isTor']) ? (bool) $data['isTor'] : null, 'Threat intelligence enriched.');
        } catch (\Throwable $e) {
            $this->logger?->info('Threat-intelligence provider failed.', ['provider' => $this->providerName(), 'message' => $e->getMessage()]);
            return new ThreatIntelligenceResult(false, $this->providerName(), message: 'Threat-intelligence provider could not be reached.');
        }
    }
}
