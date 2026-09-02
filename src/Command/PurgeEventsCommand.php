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

namespace Vtinnovations\ContaoSecuritySuite\Command;

use Contao\CoreBundle\Framework\ContaoFramework;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Style\SymfonyStyle;
use Vtinnovations\ContaoSecuritySuite\Persistence\RetentionService;

/**
 * Applies the configured retention windows to the Security Suite's telemetry:
 * security events, completed scan rows, resolved findings and finding history.
 * Every window comes from the Settings store (with the pre-settings coded
 * fallback). Safe to run from cron — it only ever deletes rows older than the
 * cutoff, so recent forensic data is never touched.
 *
 * `--days` overrides the event window for one run.
 */
#[AsCommand(
    name: 'security-suite:purge-events',
    description: 'Applies the Security Suite retention windows to events, scans and resolved findings.',
)]
final class PurgeEventsCommand extends Command
{
    public function __construct(
        private readonly RetentionService $retention,
        private readonly ContaoFramework $framework,
    ) {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this
            ->addOption('days', null, InputOption::VALUE_REQUIRED, 'Retention window in days (overrides the configured default)')
            ->addOption('dry-run', null, InputOption::VALUE_NONE, 'Report what would be deleted without deleting anything')
        ;
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $this->framework->initialize();
        $io = new SymfonyStyle($input, $output);

        $days = $input->getOption('days');
        $days = null !== $days && ctype_digit((string) $days) ? (int) $days : null;
        $dryRun = (bool) $input->getOption('dry-run');

        $result = $this->retention->purge($days, $dryRun);
        $w = $result['windows'];

        if ($dryRun) {
            $io->note(\sprintf(
                'Dry run. Windows — events: %d days, scans: %d days, finding history: %d days. Nothing was deleted.',
                $w['events'],
                $w['scans'],
                $w['findings'],
            ));

            return Command::SUCCESS;
        }

        $io->success(\sprintf(
            'Retention applied — %d event(s), %d scan(s), %d resolved finding(s), %d history row(s) removed (windows %d/%d/%d days).',
            $result['events'],
            $result['scans'],
            $result['findings'],
            $result['findingHistory'],
            $w['events'],
            $w['scans'],
            $w['findings'],
        ));

        return Command::SUCCESS;
    }
}
