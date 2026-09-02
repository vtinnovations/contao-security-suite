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

namespace Vtinnovations\ContaoSecuritySuite\Csp;

use Doctrine\DBAL\Connection;
use Psr\Log\LoggerInterface;

/**
 * Lists Contao website roots (tl_page type "root") with the context and native
 * CSP state the CSP screen needs. Reads only tl_page; fails safe to [].
 *
 * {@see self::isWebsiteRoot()} is the authoritative guard the controller uses
 * before accepting a submitted page id — a state-changing request must never be
 * able to target an ordinary content page.
 */
final class SiteRootProvider
{
    private const COLUMNS = 'id, title, dns, language, published, enableCsp, csp, cspReportOnly, cspReportLog';

    private ?array $cache = null;

    public function __construct(
        private readonly Connection $connection,
        private readonly ?LoggerInterface $logger = null,
    ) {
    }

    /**
     * @return list<SiteRoot>
     */
    public function roots(): array
    {
        if (null !== $this->cache) {
            return $this->cache;
        }

        try {
            $rows = $this->connection->fetchAllAssociative(
                'SELECT '.self::COLUMNS." FROM tl_page WHERE type = 'root' ORDER BY sorting, id",
            );
        } catch (\Throwable $e) {
            $this->logger?->warning('Security Suite could not read website roots for CSP.', ['message' => $e->getMessage()]);

            return $this->cache = [];
        }

        return $this->cache = array_map(SiteRoot::fromRow(...), $rows);
    }

    /**
     * Drops the memoised root list. {@see CspApplicator} calls this after it writes the native
     * `tl_page` CSP fields so a re-run of {@see \Vtinnovations\ContaoSecuritySuite\Check\Checks\CspConfigurationCheck}
     * in the same request (remediation verification) sees the change rather than the stale snapshot.
     */
    public function reset(): void
    {
        $this->cache = null;
    }

    public function find(int $id): ?SiteRoot
    {
        if ($id <= 0) {
            return null;
        }

        try {
            $row = $this->connection->fetchAssociative(
                'SELECT '.self::COLUMNS." FROM tl_page WHERE id = :id AND type = 'root'",
                ['id' => $id],
            );
        } catch (\Throwable $e) {
            $this->logger?->warning('Security Suite could not read a website root for CSP.', ['message' => $e->getMessage()]);

            return null;
        }

        return false === $row ? null : SiteRoot::fromRow($row);
    }

    public function isWebsiteRoot(int $id): bool
    {
        if ($id <= 0) {
            return false;
        }

        try {
            return false !== $this->connection->fetchOne("SELECT id FROM tl_page WHERE id = :id AND type = 'root'", ['id' => $id]);
        } catch (\Throwable $e) {
            $this->logger?->warning('Security Suite could not verify a website root.', ['message' => $e->getMessage()]);

            return false;
        }
    }
}
