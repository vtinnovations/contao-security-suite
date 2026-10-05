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

/** Cloudflare Firewall Access Rules adapter; it only addresses rules it creates. */
final class CloudflareEnforcementProvider implements ExternalEnforcementProviderInterface
{
    private const API = 'https://api.cloudflare.com/client/v4';
    private const NOTE_PREFIX = 'Contao Security Suite managed block';

    public function __construct(
        private readonly SecuritySuiteSettings $settings,
        private readonly ?HttpClientInterface $httpClient = null,
        private readonly ?LoggerInterface $logger = null,
    ) {
    }

    public function isConfigured(): bool
    {
        return null !== $this->httpClient
            && '' !== $this->settings->cloudflareApiToken()
            && 32 === strlen($this->settings->cloudflareZoneId())
            && 1 === preg_match('/^[a-f0-9]{32}$/i', $this->settings->cloudflareZoneId());
    }

    public function supportsBlock(): bool { return $this->isConfigured(); }

    public function supportsUnblock(): bool { return $this->isConfigured(); }

    public function providerName(): string { return 'cloudflare'; }

    public function blockIp(string $ip, ?\DateTimeImmutable $expiresAt, string $reason): ExternalActionResult
    {
        if (!$this->isConfigured()) return ExternalActionResult::failed($this->providerName(), 'block', 'Cloudflare is not configured.', false);
        if (false === filter_var($ip, FILTER_VALIDATE_IP)) return ExternalActionResult::failed($this->providerName(), 'block', 'The source is not a valid IP address.', false);

        $response = $this->request('POST', '/zones/'.$this->settings->cloudflareZoneId().'/firewall/access_rules/rules', [
            'mode' => 'block',
            'configuration' => ['type' => 'ip', 'value' => $ip],
            'notes' => self::NOTE_PREFIX.'; '.$this->safeReason($reason),
        ]);

        if (!$response['ok']) return ExternalActionResult::failed($this->providerName(), 'block', $response['message'], $response['retryable']);

        $id = isset($response['data']['id']) ? (string) $response['data']['id'] : null;
        return null === $id
            ? ExternalActionResult::failed($this->providerName(), 'block', 'Cloudflare confirmed no managed rule identifier.', true)
            : new ExternalActionResult(true, $this->providerName(), 'block', $id, 'Cloudflare edge block created.');
    }

    public function unblock(string $externalId): ExternalActionResult
    {
        if (!$this->isConfigured()) return ExternalActionResult::failed($this->providerName(), 'unblock', 'Cloudflare is not configured.', false);
        if (!preg_match('/^[A-Za-z0-9_-]{1,128}$/', $externalId)) return ExternalActionResult::failed($this->providerName(), 'unblock', 'The managed rule identifier is invalid.', false);

        $response = $this->request('DELETE', '/zones/'.$this->settings->cloudflareZoneId().'/firewall/access_rules/rules/'.$externalId);
        return $response['ok']
            ? new ExternalActionResult(true, $this->providerName(), 'unblock', $externalId, 'Cloudflare edge block removed.')
            : ExternalActionResult::failed($this->providerName(), 'unblock', $response['message'], $response['retryable']);
    }

    public function testConnection(): ExternalActionResult
    {
        if (!$this->isConfigured()) return ExternalActionResult::failed($this->providerName(), 'test', 'Cloudflare token, zone ID or HTTP client is missing.', false);
        $response = $this->request('GET', '/zones/'.$this->settings->cloudflareZoneId());
        return $response['ok']
            ? new ExternalActionResult(true, $this->providerName(), 'test', null, 'Cloudflare connection confirmed.')
            : ExternalActionResult::failed($this->providerName(), 'test', $response['message'], $response['retryable']);
    }

    public function describeCapabilities(): array
    {
        return ['Cloudflare Firewall Access Rules', 'Security Suite-managed notes', 'tracked local expiry and cleanup'];
    }

    /** @return array{ok: bool, data: array<string,mixed>, message: string, retryable: bool} */
    private function request(string $method, string $path, ?array $json = null): array
    {
        try {
            $options = [
                'timeout' => 4,
                'max_duration' => 5,
                'max_redirects' => 0,
                'auth_bearer' => $this->settings->cloudflareApiToken(),
                'headers' => ['Accept' => 'application/json'],
            ];
            if (null !== $json) $options['json'] = $json;
            $response = $this->httpClient?->request($method, self::API.$path, $options);
            if (null === $response) return ['ok' => false, 'data' => [], 'message' => 'No HTTP client is available.', 'retryable' => false];
            $status = $response->getStatusCode();
            $payload = $response->toArray(false);
            $ok = $status >= 200 && $status < 300 && true === ($payload['success'] ?? false);
            if ($ok) return ['ok' => true, 'data' => is_array($payload['result'] ?? null) ? $payload['result'] : [], 'message' => '', 'retryable' => false];
            $message = 'Cloudflare API request failed (HTTP '.$status.').';
            if (is_array($payload['errors'] ?? null) && isset($payload['errors'][0]['message'])) $message = 'Cloudflare API rejected the request: '.mb_substr((string) $payload['errors'][0]['message'], 0, 180);
            return ['ok' => false, 'data' => [], 'message' => $message, 'retryable' => $status >= 500 || 429 === $status];
        } catch (\Throwable $e) {
            $this->logger?->warning('Cloudflare provider request failed.', ['operation' => strtolower($method), 'message' => $e->getMessage()]);
            return ['ok' => false, 'data' => [], 'message' => 'Cloudflare could not be reached.', 'retryable' => true];
        }
    }

    private function safeReason(string $reason): string
    {
        return preg_replace('/[^A-Za-z0-9 .:_-]/', '', mb_substr($reason, 0, 120)) ?: 'Security Suite escalation';
    }
}
