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
use Vtinnovations\ContaoSecuritySuite\Persistence\RetentionService;

/**
 * Applies the configured retention windows once a day through Contao's cron
 * framework. It only removes rows older than the (bounded) configured windows,
 * so recent security history is never destroyed.
 */
final class RetentionCron
{
    public function __construct(
        private readonly RetentionService $retention,
        private readonly ?LoggerInterface $logger = null,
    ) {
    }

    #[AsCronJob('daily')]
    public function __invoke(): void
    {
        try {
            $result = $this->retention->purge();
            $this->logger?->info('Security Suite retention cron applied.', [
                'events' => $result['events'],
                'scans' => $result['scans'],
                'findings' => $result['findings'],
            ]);
        } catch (\Throwable $e) {
            $this->logger?->error('Security Suite retention cron failed.', ['message' => $e->getMessage()]);
        }
    }
}
