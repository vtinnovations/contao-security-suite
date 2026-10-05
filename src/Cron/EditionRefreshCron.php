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

namespace Vtinnovations\ContaoSecuritySuite\Cron;

use Contao\CoreBundle\DependencyInjection\Attribute\AsCronJob;
use Psr\Log\LoggerInterface;
use Vtinnovations\ContaoSecuritySuite\Edition\EditionRegistrar;
use Vtinnovations\ContaoSecuritySuite\Edition\EditionResolver;
use Vtinnovations\ContaoSecuritySuite\Persistence\EditionNotes;

/**
 * The online-refresh half of revocation enforcement.
 *
 * Push delivery to {@see \Vtinnovations\ContaoSecuritySuite\Controller\RecordDeliveryController}
 * cannot be guaranteed — an installation may be offline, firewalled or deliberately blocking inbound
 * V&T.ONE requests. So a protected paid entitlement also carries a signed refresh lease
 * (`license_refresh_required_at` / `license_grace_until`), and this job is what actually calls the
 * vendor back before the lease runs out.
 *
 * It only acts when there is an authentic key on disk and the last verification is stale. A
 * successful refresh picks up a renewal, a domain-set change or a revocation; an unreachable vendor
 * changes nothing, and the signed grace period in {@see EditionResolver} is what eventually fails a
 * never-refreshed paid entitlement closed. A build without Contao cron running simply never
 * refreshes — the administrator panel says so and offers a manual "Update Licence".
 */
final class EditionRefreshCron
{
    /**
     * How stale a verification must be before a background refresh is attempted. Comfortably shorter
     * than any sane signed grace window, so several attempts fall inside it.
     */
    private const REFRESH_AFTER_SECONDS = 12 * 3600;

    public function __construct(
        private readonly EditionResolver $resolver,
        private readonly EditionRegistrar $registrar,
        private readonly EditionNotes $notes,
        private readonly ?LoggerInterface $logger = null,
    ) {
    }

    #[AsCronJob('hourly')]
    public function hourly(): void
    {
        $this->maybeRefresh();
    }

    #[AsCronJob('daily')]
    public function daily(): void
    {
        $this->maybeRefresh();
    }

    private function maybeRefresh(): void
    {
        try {
            if ('' === $this->resolver->authenticatedKey()) {
                return;
            }

            if (!$this->notes->isStale(self::REFRESH_AFTER_SECONDS)) {
                return;
            }

            $result = $this->registrar->refresh();

            $this->logger?->info('Security Suite licence refresh attempted.', [
                'operation' => 'edition_refresh',
                'result'    => $result['status'],
            ]);
        } catch (\Throwable $e) {
            $this->logger?->error('Security Suite licence refresh failed.', ['message' => $e->getMessage()]);
        }
    }
}
