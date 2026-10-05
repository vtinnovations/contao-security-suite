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

namespace Vtinnovations\ContaoSecuritySuite\Site;

use Doctrine\DBAL\Connection;
use Psr\Log\LoggerInterface;

/**
 * Reads the security-relevant configuration of every Contao website root
 * (tl_page type "root"): HTTPS enforcement and CSP mode. Fails safe to an empty
 * list — a fresh installation legitimately has no roots yet.
 */
final class RootPageInspector
{
    private ?array $cache = null;

    public function __construct(
        private readonly Connection $connection,
        private readonly ?LoggerInterface $logger = null,
    ) {
    }

    /** Drop the memoised roots (remediation verification re-reads tl_page after a write). */
    public function reset(): void
    {
        $this->cache = null;
    }

    /**
     * @return list<RootPage>
     */
    public function roots(): array
    {
        if (null !== $this->cache) {
            return $this->cache;
        }

        try {
            $rows = $this->connection->fetchAllAssociative(
                "SELECT id, dns, title, useSSL, enableCsp, csp, cspReportOnly, cspReportLog, published
                 FROM tl_page WHERE type = 'root' ORDER BY sorting, id",
            );
        } catch (\Throwable $e) {
            $this->logger?->warning('Security Suite could not read website roots.', ['message' => $e->getMessage()]);

            return $this->cache = [];
        }

        return $this->cache = array_map(static fn (array $r): RootPage => new RootPage(
            id: (int) $r['id'],
            dns: (string) ($r['dns'] ?? ''),
            title: (string) ($r['title'] ?? ''),
            useSsl: (bool) $r['useSSL'],
            cspEnabled: (bool) $r['enableCsp'],
            cspReportOnly: (bool) $r['cspReportOnly'],
            published: (bool) $r['published'],
            csp: (string) ($r['csp'] ?? ''),
            cspReportLog: (bool) $r['cspReportLog'],
        ), $rows);
    }
}
