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
use Vtinnovations\ContaoSecuritySuite\Protection\ThreatIntelligenceService;

/** Refreshes a small queued enrichment batch; never runs on the HTTP hot path. */
final class ThreatIntelligenceCron
{
    public function __construct(private readonly ThreatIntelligenceService $intelligence, private readonly ?LoggerInterface $logger = null) {}

    #[AsCronJob('daily')]
    public function __invoke(): void
    {
        try { $this->logger?->info('Security Suite threat-intelligence queue processed.', ['enriched' => $this->intelligence->processPending(20)]); } catch (\Throwable $e) { $this->logger?->warning('Security Suite threat-intelligence queue failed.', ['message' => $e->getMessage()]); }
    }
}
