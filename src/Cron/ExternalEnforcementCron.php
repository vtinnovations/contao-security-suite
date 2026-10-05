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
use Vtinnovations\ContaoSecuritySuite\Protection\ExternalEnforcementService;

/** Processes only bounded Security Suite-owned provider work outside request handling. */
final class ExternalEnforcementCron
{
    public function __construct(private readonly ExternalEnforcementService $external, private readonly ?LoggerInterface $logger = null) {}

    #[AsCronJob('hourly')]
    public function __invoke(): void
    {
        try { $this->logger?->info('Security Suite external enforcement queue processed.', $this->external->processPending(20)); } catch (\Throwable $e) { $this->logger?->warning('Security Suite external enforcement queue failed.', ['message' => $e->getMessage()]); }
    }
}
