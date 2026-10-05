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
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Style\SymfonyStyle;
use Vtinnovations\ContaoSecuritySuite\Edition\EntitlementDeniedException;
use Vtinnovations\ContaoSecuritySuite\Enum\ScanTrigger;
use Vtinnovations\ContaoSecuritySuite\Scan\ScanRunner;

/**
 * Runs the security audit from the command line (for cron / deployment).
 *
 * It shares one runner with the backend button, so there is no duplicated
 * scanner logic. AUDIT ONLY — it changes nothing on the site.
 *
 * Exit codes: 0 clean, 1 medium findings or check errors, 2 high findings,
 * 3 critical findings, 4 the scan itself failed, 5 no valid signed Free or Pro licence (an audit
 * is a licensed operation in every edition — unlicensed is not Free).
 */
#[AsCommand(
    name: 'security-suite:scan',
    description: 'Runs the Security Suite audit checks and records the result (read-only).',
)]
final class ScanCommand extends Command
{
    public function __construct(
        private readonly ScanRunner $scanRunner,
        private readonly ContaoFramework $framework,
    ) {
        parent::__construct();
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $this->framework->initialize();
        $io = new SymfonyStyle($input, $output);

        try {
            $summary = $this->scanRunner->run(ScanTrigger::Cli);
        } catch (EntitlementDeniedException) {
            $io->error('The security audit needs a valid signed Contao Security Suite licence (Free or Pro). Activate one under Settings → V‑T.ONE Licence management.');

            return 5;
        } catch (\Throwable $e) {
            $io->error('The security audit could not be completed: '.$e->getMessage());

            return 4;
        }

        $rows = [];
        foreach ($summary->results as $result) {
            $rows[] = [$result->key, strtoupper($result->outcome->value), $result->title];
        }
        $io->table(['Check', 'Outcome', 'Title'], $rows);

        foreach ($summary->erroredCheckKeys as $key) {
            $io->warning(\sprintf('Check "%s" could not run.', $key));
        }

        $counts = $summary->openSeverityCounts;
        $io->definitionList(
            ['Scan id' => (string) $summary->scanId],
            ['Checks' => \sprintf('%d run, %d passed, %d errored', $summary->totalChecks, $summary->passedChecks, $summary->erroredChecks())],
            ['Score' => $summary->score->hasScore() ? \sprintf('%d / 100 (based on %d implemented checks)', $summary->score->total, $summary->score->implementedCheckCount) : 'not enough scored checks yet'],
            ['Open findings' => \sprintf('%d critical, %d high, %d medium, %d low', $counts['critical'], $counts['high'], $counts['medium'], $counts['low'])],
            ['Duration' => $summary->durationMs.' ms'],
        );

        if ([] !== $summary->findingChanges->opened || [] !== $summary->findingChanges->resolved) {
            $io->writeln(\sprintf(
                '<info>%d finding(s) newly opened, %d reopened, %d resolved.</info>',
                \count($summary->findingChanges->opened),
                \count($summary->findingChanges->reopened),
                \count($summary->findingChanges->resolved),
            ));
        }

        $io->success('Security audit recorded.');

        return match (true) {
            $counts['critical'] > 0 => 3,
            $counts['high'] > 0 => 2,
            $counts['medium'] > 0 || $summary->erroredChecks() > 0 => 1,
            default => 0,
        };
    }
}
