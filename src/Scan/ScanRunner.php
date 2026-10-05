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

namespace Vtinnovations\ContaoSecuritySuite\Scan;

use Psr\Log\LoggerInterface;
use Vtinnovations\ContaoSecuritySuite\Check\CheckRegistry;
use Vtinnovations\ContaoSecuritySuite\Check\CheckResult;
use Vtinnovations\ContaoSecuritySuite\Clock\Clock;
use Vtinnovations\ContaoSecuritySuite\Enum\CheckOutcome;
use Vtinnovations\ContaoSecuritySuite\Enum\EventType;
use Vtinnovations\ContaoSecuritySuite\Enum\ScanTrigger;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingSyncResult;
use Vtinnovations\ContaoSecuritySuite\Persistence\ScanRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;

/**
 * Runs every registered audit check, persists the scan and its findings, and
 * emits the resulting security events. The single entry point for both the
 * backend "Run scan" button and the security-suite:scan CLI command.
 *
 * AUDIT ONLY: it reads configuration and database state and writes to the
 * Security Suite's own tables. It never changes CSP, HSTS, users, sessions,
 * packages or server configuration.
 *
 * Isolation (see also #32): each check runs in its own try/catch, so one check
 * throwing is recorded as "could not run" and the others still complete. A
 * genuine infrastructure failure (cannot open the scan row, cannot sync
 * findings) marks the scan failed and rethrows so the caller can report it.
 */
final class ScanRunner
{
    public function __construct(
        private readonly CheckRegistry $registry,
        private readonly ScoringService $scoring,
        private readonly ScanRepository $scans,
        private readonly FindingRepository $findings,
        private readonly SecurityEventRepository $events,
        private readonly Clock $clock,
        private readonly ?LoggerInterface $logger = null,
        private readonly ?\Vtinnovations\ContaoSecuritySuite\Edition\EntitlementPolicy $entitlement = null,
    ) {
    }

    /**
     * @param bool $emitLifecycleEvents record the Scan started / completed events. The
     *                                  remediation coordinator sets this to false because
     *                                  its own remediation events already carry the meaning
     *                                  and a Fix should not spam the event log (#6).
     */
    public function run(ScanTrigger $trigger, ?string $actor = null, bool $emitLifecycleEvents = true): ScanSummary
    {
        // The boundary of the analysis engine itself: whichever entry point got here (dashboard POST,
        // CLI, cron, remediation re-scan, a future caller), an installation without a valid signed Free
        // or Pro licence runs nothing. A null policy means "not gated" (unit tests that exercise the engine).
        $this->entitlement?->mustAllow(\Vtinnovations\ContaoSecuritySuite\Edition\EntitlementPolicy::ANALYSE);

        $startedAt = $this->clock->now();
        $startedMicro = microtime(true);
        $scanId = $this->scans->open($trigger);

        if ($emitLifecycleEvents) {
            $this->events->recordEvent(
                EventType::ScanStarted,
                Severity::Info,
                'info',
                'scan',
                null !== $actor ? \sprintf('Security audit scan started by %s', $actor) : 'Security audit scan started',
                array_filter(['trigger' => $trigger->value, 'checks' => $this->registry->count(), 'actor' => $actor], static fn ($v): bool => null !== $v),
                $scanId,
            );
        }

        try {
            // A risk acceptance whose expiry date has passed becomes open (and
            // attention-worthy) again before this scan reconciles findings.
            $this->emitExpiredRiskAcceptances($this->findings->expireLapsedRiskAcceptances($this->clock->now()), $scanId);

            [$results, $erroredKeys] = $this->executeChecks();

            $breakdown = $this->scoring->score($results, $this->registry->count());

            $findingInputs = array_map(
                static fn (CheckResult $r) => $r->toFindingInput(),
                array_values(array_filter($results, static fn (CheckResult $r): bool => $r->producesFinding())),
            );

            $sync = $this->findings->syncFromScan($findingInputs, $scanId);
            $counts = $this->findings->openSeverityCounts();

            $passed = \count(array_filter($results, static fn (CheckResult $r): bool => CheckOutcome::Passed === $r->outcome));
            $durationMs = (int) round((microtime(true) - $startedMicro) * 1000);

            $this->scans->complete(
                $scanId,
                $breakdown->total,
                $this->registry->count(),
                $passed,
                \count($erroredKeys),
                ['info' => 0, 'low' => $counts['low'], 'medium' => $counts['medium'], 'high' => $counts['high'], 'critical' => $counts['critical']],
                $durationMs,
                $breakdown->categoryScores,
            );

            if ($emitLifecycleEvents) {
                $this->emitFindingEvents($sync, $scanId, $results);

                $this->events->recordEvent(
                    EventType::ScanCompleted,
                    $this->completionSeverity($counts, $erroredKeys),
                    'info',
                    'scan',
                    \sprintf(
                        'Security audit scan completed: %d checks, %d passed, %d finding(s) open',
                        $this->registry->count(),
                        $passed,
                        array_sum($counts),
                    ),
                    [
                        'trigger' => $trigger->value,
                        'score' => $breakdown->total ?? 'n/a',
                        'errored' => \count($erroredKeys),
                        'durationMs' => $durationMs,
                    ],
                    $scanId,
                );
            }

            return new ScanSummary(
                scanId: $scanId,
                startedAt: $startedAt,
                durationMs: $durationMs,
                totalChecks: $this->registry->count(),
                passedChecks: $passed,
                results: $results,
                erroredCheckKeys: $erroredKeys,
                score: $breakdown,
                findingChanges: $sync,
                openSeverityCounts: $counts,
            );
        } catch (\Throwable $e) {
            $this->logger?->error('Security Suite scan failed to complete.', ['scan' => $scanId, 'exception' => $e::class, 'message' => $e->getMessage()]);
            $this->scans->markFailed($scanId);

            try {
                $this->events->recordEvent(
                    EventType::ScanFailed,
                    Severity::High,
                    'failure',
                    'scan',
                    'Security audit scan failed to complete',
                    ['trigger' => $trigger->value, 'exception' => $e::class],
                    $scanId,
                );
            } catch (\Throwable) {
                // Best effort only — never mask the original failure.
            }

            throw $e;
        }
    }

    /**
     * @param list<array{id: int, checkKey: string, severity: string, title: string}> $expired
     */
    private function emitExpiredRiskAcceptances(array $expired, int $scanId): void
    {
        foreach ($expired as $finding) {
            $this->events->recordEvent(
                EventType::FindingRiskExpired,
                Severity::tryFrom($finding['severity']) ?? Severity::Medium,
                'info',
                'scan',
                'Risk acceptance expired: '.$finding['title'],
                ['checkKey' => $finding['checkKey'], 'findingId' => $finding['id']],
                $scanId,
            );
        }
    }

    /**
     * @return array{0: list<CheckResult>, 1: list<string>}
     */
    private function executeChecks(): array
    {
        $results = [];
        $errored = [];

        foreach ($this->registry->all() as $check) {
            try {
                $results[] = $check->run();
            } catch (\Throwable $e) {
                $errored[] = $check->key();
                $this->logger?->error('A security check could not run.', [
                    'check' => $check->key(),
                    'exception' => $e::class,
                    'message' => $e->getMessage(),
                ]);
            }
        }

        return [$results, $errored];
    }

    private function emitFindingEvents(FindingSyncResult $sync, int $scanId, array $results): void
    {
        $byKey = [];
        foreach ($results as $result) {
            $byKey[$result->key] = $result;
        }

        foreach ([...$sync->opened, ...$sync->reopened] as $key) {
            $result = $byKey[$key] ?? null;
            $reopened = \in_array($key, $sync->reopened, true);
            $this->events->recordEvent(
                $reopened ? EventType::FindingReopened : EventType::FindingOpened,
                $result?->severity ?? Severity::Medium,
                'info',
                'scan',
                \sprintf('%s: %s', $reopened ? 'Finding reopened' : 'New finding', $result?->title ?? $key),
                ['checkKey' => $key],
                $scanId,
            );
        }

        foreach ($sync->resolved as $key) {
            $this->events->recordEvent(
                EventType::FindingResolved,
                Severity::Success,
                'success',
                'scan',
                'Finding resolved: '.$key,
                ['checkKey' => $key],
                $scanId,
            );
        }
    }

    /**
     * @param array{critical:int,high:int,medium:int,low:int} $counts
     * @param list<string>                                    $erroredKeys
     */
    private function completionSeverity(array $counts, array $erroredKeys): Severity
    {
        if ($counts['critical'] > 0) {
            return Severity::Critical;
        }

        if ($counts['high'] > 0) {
            return Severity::High;
        }

        if ([] !== $erroredKeys || $counts['medium'] > 0) {
            return Severity::Warning;
        }

        return Severity::Info;
    }
}
