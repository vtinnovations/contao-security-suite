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

namespace Vtinnovations\ContaoSecuritySuite\Headers;

use Psr\Log\LoggerInterface;
use Symfony\Contracts\HttpClient\HttpClientInterface;
use Vtinnovations\ContaoSecuritySuite\Csp\SiteRoot;

/**
 * Fetches the real frontend HTTP response for a website root and records which
 * security headers are actually present. Only ever called during an explicit
 * audit scan or a manual audit — never on a dashboard or module page load.
 *
 * It is deliberately conservative: a 5-second timeout, at most 5 redirects, and
 * every failure (offline, TLS error, redirect loop, non-routable / dev host) is
 * caught and returned as "not observed" rather than thrown.
 */
final class EffectiveHeaderProbe
{
    public function __construct(
        private readonly ?HttpClientInterface $httpClient = null,
        private readonly ?LoggerInterface $logger = null,
    ) {
    }

    public function probe(SiteRoot $root): ObservedHeaders
    {
        $url = $this->url($root);

        if (null === $url) {
            return ObservedHeaders::unavailable('', 'The website root has no domain configured, so its live response cannot be fetched.');
        }

        if (null === $this->httpClient) {
            return ObservedHeaders::unavailable($url, 'No HTTP client is available in this environment.');
        }

        if ($this->looksLocal($root->dns)) {
            return ObservedHeaders::unavailable($url, 'The host looks like a local / development domain and was not contacted.');
        }

        try {
            $response = $this->httpClient->request('GET', $url, [
                'timeout' => 5,
                'max_redirects' => 5,
                'headers' => ['User-Agent' => 'ContaoSecuritySuite-HeaderAudit/1.0'],
            ]);

            $status = $response->getStatusCode();
            $rawHeaders = $response->getHeaders(false);
            $info = $response->getInfo();
        } catch (\Throwable $e) {
            $this->logger?->info('Security Suite header probe could not reach a website root.', ['url' => $url, 'message' => $e->getMessage()]);

            return ObservedHeaders::unavailable($url, 'The response could not be fetched: '.$e->getMessage());
        }

        $headers = [];

        foreach ($rawHeaders as $name => $values) {
            $headers[strtolower((string) $name)] = array_values(array_map('strval', (array) $values));
        }

        return new ObservedHeaders(
            available: true,
            url: $url,
            statusCode: $status,
            headers: $headers,
            error: null,
            finalUrl: \is_string($info['url'] ?? null) ? $info['url'] : $url,
        );
    }

    private function url(SiteRoot $root): ?string
    {
        $dns = trim($root->dns);

        if ('' === $dns) {
            return null;
        }

        // useSSL is not on SiteRoot; assume https for a real public host — the
        // HTTPS/HSTS posture is audited separately by the dedicated checks.
        return 'https://'.$dns.'/';
    }

    private function looksLocal(string $host): bool
    {
        $host = strtolower(trim($host));

        if ('' === $host || 'localhost' === $host) {
            return true;
        }

        foreach (['.local', '.test', '.localhost', '.internal', '.example', '.invalid'] as $suffix) {
            if (str_ends_with($host, $suffix)) {
                return true;
            }
        }

        // A private / reserved IP literal is never a routable public host.
        if (filter_var($host, FILTER_VALIDATE_IP)) {
            return !filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE);
        }

        return false;
    }
}
