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

namespace Vtinnovations\ContaoSecuritySuite\Files;

use Psr\Log\LoggerInterface;
use Symfony\Contracts\HttpClient\HttpClientInterface;
use Vtinnovations\ContaoSecuritySuite\Csp\SiteRootProvider;
use Vtinnovations\ContaoSecuritySuite\Site\PublicHostPolicy;

/**
 * Checks whether a small set of sensitive files that exist below the document
 * root are actually reachable over HTTP. Only ever called from an audit scan,
 * with a tight timeout, a hard request cap and full failure tolerance (offline
 * / dev host => "could not determine").
 */
final class HttpExposureProbe
{
    private const MAX_REQUESTS = 15;

    public function __construct(
        private readonly SiteRootProvider $roots,
        private readonly ?HttpClientInterface $httpClient = null,
        private readonly ?LoggerInterface $logger = null,
        private readonly ?PublicHostPolicy $hostPolicy = null,
    ) {
    }

    /**
     * @param list<string> $publicRelativePaths e.g. ["public/.env", "web/composer.json"]
     *
     * @return array<string, bool|null> path => true (reachable) / false (not) / null (undetermined)
     */
    public function check(array $publicRelativePaths): array
    {
        $result = array_fill_keys($publicRelativePaths, null);
        $base = $this->baseUrl();

        if (null === $this->httpClient || null === $base) {
            return $result;
        }

        $checked = 0;

        foreach ($publicRelativePaths as $path) {
            if ($checked >= self::MAX_REQUESTS) {
                break;
            }

            $webPath = preg_replace('#^(public|web)/#', '', $path);
            ++$checked;

            try {
                $response = $this->httpClient->request('GET', rtrim($base, '/').'/'.ltrim((string) $webPath, '/'), [
                    'timeout' => 4,
                    'max_redirects' => 0,
                    'headers' => ['User-Agent' => 'ContaoSecuritySuite-ExposureAudit/1.0', 'Range' => 'bytes=0-0'],
                ]);
                $status = $response->getStatusCode();
                $result[$path] = $status >= 200 && $status < 300;
            } catch (\Throwable $e) {
                $this->logger?->info('Security Suite exposure probe request failed.', ['path' => $path, 'message' => $e->getMessage()]);
                $result[$path] = null;
            }
        }

        return $result;
    }

    private function baseUrl(): ?string
    {
        foreach ($this->roots->roots() as $root) {
            $dns = ($this->hostPolicy ?? new PublicHostPolicy())->normalize($root->dns);

            if (null !== $dns && !($this->hostPolicy ?? new PublicHostPolicy())->isLocal($dns)) {
                return 'https://'.$dns;
            }
        }

        return null;
    }

}
