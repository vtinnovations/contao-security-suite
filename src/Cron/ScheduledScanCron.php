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
use Vtinnovations\ContaoSecuritySuite\Enum\ScanTrigger;
use Vtinnovations\ContaoSecuritySuite\Scan\ScanRunner;
use Vtinnovations\ContaoSecuritySuite\Settings\SecuritySuiteSettings;

/**
 * The real scheduled-scan mechanism: a Contao cron job.
 *
 * It is registered on every interval Contao supports but does nothing unless
 * the Settings module has scheduled scans enabled AND the configured frequency
 * matches the interval being fired. This keeps the whole thing driven by
 * Contao's own `contao:cron` runner — no daemon, no duplicate scanner.
 *
 * If Contao cron is not triggered on the server, nothing runs — and the
 * Settings screen says so honestly and offers the direct
 * `security-suite:scan` command instead.
 */
final class ScheduledScanCron
{
    public function __construct(
        private readonly ScanRunner $scanRunner,
        private readonly SecuritySuiteSettings $settings,
        private readonly ?LoggerInterface $logger = null,
    ) {
    }

    #[AsCronJob('hourly')]
    public function hourly(): void
    {
        $this->maybeRun('hourly');
    }

    #[AsCronJob('daily')]
    public function daily(): void
    {
        $this->maybeRun('daily');
    }

    #[AsCronJob('weekly')]
    public function weekly(): void
    {
        $this->maybeRun('weekly');
    }

    private function maybeRun(string $interval): void
    {
        if (!$this->settings->scheduledScansEnabled() || $this->settings->scanFrequency() !== $interval) {
            return;
        }

        try {
            $summary = $this->scanRunner->run(ScanTrigger::Scheduled);
            $this->logger?->info('Security Suite scheduled scan completed.', [
                'scan' => $summary->scanId,
                'score' => $summary->score->total,
                'open' => $summary->openFindingsTotal(),
            ]);
        } catch (\Vtinnovations\ContaoSecuritySuite\Edition\EntitlementDeniedException) {
            // No valid signed licence: a scheduled audit is a licensed operation and simply does not run.
            $this->logger?->info('Security Suite scheduled scan skipped: no valid licence.');
        } catch (\Throwable $e) {
            $this->logger?->error('Security Suite scheduled scan failed.', ['message' => $e->getMessage()]);
        }
    }
}
