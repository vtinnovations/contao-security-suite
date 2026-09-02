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

namespace Vtinnovations\ContaoSecuritySuite\Remediation;

use Doctrine\DBAL\Connection;
use Psr\Log\LoggerInterface;
use Vtinnovations\ContaoSecuritySuite\Enum\EventType;
use Vtinnovations\ContaoSecuritySuite\Enum\RemediationClass;
use Vtinnovations\ContaoSecuritySuite\Enum\ScanTrigger;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRecord;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Scan\ScanRunner;

/**
 * The single coordination point for one-click remediation (#3, #4, #11).
 *
 * Flow for one finding: PREVIEW → APPLY (idempotent handler) → VERIFY (re-run
 * that one check) → RE-SCAN (refresh score + all findings) → RESOLVED. If APPLY
 * throws or VERIFY fails, the finding stays open, the failure is logged and
 * recorded, and unrelated fixes in a bulk run still proceed (#35).
 *
 * It never applies a non-automatic remediation, never touches a finding that is
 * not open, and never resolves a finding whose condition is still present.
 */
final class RemediationCoordinator
{
    public function __construct(
        private readonly FindingRepository $findings,
        private readonly RemediationRegistry $registry,
        private readonly RemediationVerifier $verifier,
        private readonly RemediationHistoryRepository $history,
        private readonly RemediationLock $lock,
        private readonly ScanRunner $scanRunner,
        private readonly SecurityEventRepository $events,
        private readonly Connection $connection,
        private readonly ?LoggerInterface $logger = null,
        private readonly ?\Vtinnovations\ContaoSecuritySuite\Edition\EntitlementPolicy $entitlement = null,
    ) {
    }

    /**
     * Remediation is a Contao Security Suite Pro capability. This is the defence-in-depth boundary:
     * even a request that reaches the coordinator directly (a crafted POST, a future caller, a
     * console path) changes nothing when the installation is Free. The parameter is optional so the
     * existing remediation tests keep working unchanged; null means "not gated".
     */
    private function remediationLocked(): bool
    {
        return null !== $this->entitlement
            && !$this->entitlement->allows(\Vtinnovations\ContaoSecuritySuite\Edition\EntitlementPolicy::REMEDIATION);
    }

    // ---- preview -------------------------------------------------------

    public function previewFinding(int $findingId): ?RemediationFindingView
    {
        $finding = $this->findings->find($findingId);

        if (null === $finding) {
            return null;
        }

        $handler = $this->registry->handlerFor($finding);
        $class = $handler?->class() ?? $this->registry->catalog()->classFor($finding->checkKey);

        [$preview, $eligible, $reason] = $this->resolvePreview($finding, $handler, $class);
        $rollback = null !== $this->history->lastRollbackable($findingId);

        return new RemediationFindingView(
            finding: $finding,
            class: $class,
            handlerKey: $handler?->key(),
            actionLabelKey: $handler?->labelKey(),
            preview: $preview,
            eligible: $eligible,
            ineligibleReason: $reason,
            rollbackAvailable: $rollback,
            history: $this->history->forFinding($findingId),
        );
    }

    /**
     * @return array{0: RemediationPreview, 1: bool, 2: ?string}
     */
    private function resolvePreview(FindingRecord $finding, ?RemediationHandler $handler, RemediationClass $class): array
    {
        if (null !== $handler && $class->isAutomatic()) {
            $eligibility = $handler->canRun($finding);

            return [$handler->preview($finding), $eligibility->eligible, $eligibility->reason];
        }

        $catalog = $this->registry->catalog();

        return [
            new RemediationPreview(
                class: $class,
                currentState: $finding->summary,
                proposedState: '',
                whyItHelps: $finding->summary,
                compatibilityImpact: '',
                rollbackAvailable: false,
                assistUrl: $this->assistUrl($catalog->assistModule($finding->checkKey)),
                assistLabelKey: $catalog->assistLabelKey($finding->checkKey),
                instructionKey: $catalog->instructionKey($finding->checkKey),
            ),
            false,
            null,
        ];
    }

    private function assistUrl(?string $module): ?string
    {
        return null !== $module ? '/contao?do='.$module : null;
    }

    // ---- plans --------------------------------------------------------

    public function buildPlan(string $scope, ?string $category = null): RemediationPlan
    {
        return $this->planFor($scope, $category, null, null === $category ? null : [$category]);
    }

    /**
     * The remediation plan for one Security Suite section — its own finding categories only (#6).
     */
    public function buildSectionPlan(\Vtinnovations\ContaoSecuritySuite\Navigation\SecuritySuiteModule $module): RemediationPlan
    {
        return $this->planFor('section:'.$module->value, null, $module->value, $module->findingCategories());
    }

    /**
     * @param list<string>|null $categories
     */
    private function planFor(string $scope, ?string $category, ?string $section, ?array $categories): RemediationPlan
    {
        $open = $this->findings->openFindings();

        if (null !== $categories) {
            $open = array_values(array_filter($open, static fn (FindingRecord $f): bool => \in_array($f->category, $categories, true)));
        }

        $safe = $confirm = $manual = [];
        $catalog = $this->registry->catalog();

        foreach ($open as $finding) {
            $handler = $this->registry->handlerFor($finding);
            $class = $handler?->class() ?? $catalog->classFor($finding->checkKey);

            $eligible = true;
            $reason = null;
            $whatChanges = $finding->summary;

            if (null !== $handler && $class->isAutomatic()) {
                $eligibility = $handler->canRun($finding);
                $eligible = $eligibility->eligible;
                $reason = $eligibility->reason;
                if ($eligible) {
                    $preview = $handler->preview($finding);
                    $whatChanges = $preview->proposedState ?: implode('; ', $preview->changes) ?: $finding->summary;
                }
            }

            $item = new RemediationPlanItem(
                finding: $finding,
                class: $class,
                eligible: $eligible,
                ineligibleReason: $reason,
                whatWillChange: $whatChanges,
                assistUrl: $this->assistUrl($catalog->assistModule($finding->checkKey)),
                assistLabelKey: $catalog->assistLabelKey($finding->checkKey),
                instructionKey: $catalog->instructionKey($finding->checkKey),
            );

            match (true) {
                $item->autoSelected() => $safe[] = $item,
                $item->needsConfirmation() => $confirm[] = $item,
                default => $manual[] = $item,
            };
        }

        return new RemediationPlan($scope, $category, $safe, $confirm, $manual, $section);
    }

    /**
     * A cheap per-finding remediation hint for the list rows (#20): the class, whether a one-click
     * fix is currently possible, and — for assisted/manual findings — the deep link and its label.
     * No preview is built, so this is safe to call for a whole page of findings.
     *
     * @param list<FindingRecord> $findings
     *
     * @return array<int, array{class: string, fixable: bool, labelKey: ?string, assistUrl: ?string, assistLabelKey: ?string}>
     */
    public function rowRemediation(array $findings): array
    {
        $catalog = $this->registry->catalog();
        $out = [];

        foreach ($findings as $finding) {
            if (!$finding->isOpen()) {
                continue;
            }

            $handler = $this->registry->handlerFor($finding);
            $class = $handler?->class() ?? $catalog->classFor($finding->checkKey);

            $fixable = null !== $handler && $class->isAutomatic() && $handler->canRun($finding)->eligible;

            $out[$finding->id] = [
                'class' => $class->value,
                'fixable' => $fixable,
                'labelKey' => $handler?->labelKey(),
                'assistUrl' => null !== ($m = $catalog->assistModule($finding->checkKey)) ? '/contao?do='.$m : null,
                'assistLabelKey' => $catalog->assistLabelKey($finding->checkKey),
            ];
        }

        return $out;
    }

    // ---- single fix -------------------------------------------------

    public function remediateFinding(int $findingId, string $actor, bool $rescan = true, string $scope = 'single'): RemediationOutcome
    {
        if ($this->remediationLocked()) {
            return new RemediationOutcome($findingId, '', RemediationOutcome::NOT_ELIGIBLE, 'Automatic remediation requires Contao Security Suite Pro.');
        }

        $finding = $this->findings->find($findingId);

        if (null === $finding) {
            return new RemediationOutcome($findingId, '', RemediationOutcome::NOT_ELIGIBLE, 'The finding does not exist.');
        }

        if (!$finding->isOpen()) {
            return new RemediationOutcome($findingId, $finding->checkKey, RemediationOutcome::ALREADY_RESOLVED, 'The finding is already resolved.');
        }

        $handler = $this->registry->handlerFor($finding);
        $class = $handler?->class() ?? $this->registry->catalog()->classFor($finding->checkKey);

        if (null === $handler || !$class->isAutomatic()) {
            return new RemediationOutcome($findingId, $finding->checkKey, RemediationOutcome::SKIPPED_MANUAL, 'This finding requires manual or assisted action.');
        }

        $eligibility = $handler->canRun($finding);
        if (!$eligibility->eligible) {
            return new RemediationOutcome($findingId, $finding->checkKey, RemediationOutcome::NOT_ELIGIBLE, $eligibility->reason ?? 'The finding cannot be fixed automatically right now.');
        }

        $remId = $this->history->begin($findingId, $finding->checkKey, $handler->key(), $class, $scope, $actor);

        try {
            $application = $handler->apply($finding, $actor);
        } catch (\Throwable $e) {
            $this->logger?->error('Security Suite remediation failed.', [
                'finding' => $findingId,
                'handler' => $handler->key(),
                'exception' => $e::class,
                'message' => $e->getMessage(),
            ]);
            $this->findings->recordRemediationFailure($findingId, $actor, 'The automatic fix could not be applied.');
            $this->history->complete($remId, RemediationOutcome::FAILED, false, false, 'The automatic fix could not be applied.');
            $this->emit(EventType::RemediationFailed, Severity::High, 'failure', $finding, $actor, $scope, ['stage' => 'apply']);

            return new RemediationOutcome($findingId, $finding->checkKey, RemediationOutcome::FAILED, 'The automatic fix could not be applied. It is safe to try again.', remediationId: $remId);
        }

        $verify = $this->verifier->verify($finding);

        if (!$verify['verified']) {
            $this->findings->recordRemediationFailure($findingId, $actor, $verify['reason'] ?? 'verification failed');
            $this->history->complete($remId, RemediationOutcome::VERIFICATION_FAILED, false, $application->rollbackAvailable, $application->summary, $application->snapshot);
            $this->emit(EventType::RemediationFailed, Severity::Medium, 'failure', $finding, $actor, $scope, ['stage' => 'verify', 'reason' => $verify['reason']]);

            if ($rescan) {
                $this->rescan($actor);
            }

            return new RemediationOutcome(
                $findingId,
                $finding->checkKey,
                RemediationOutcome::VERIFICATION_FAILED,
                'The configuration was changed but the condition is still present — the finding stays open.',
                changes: $application->changes,
                remediationId: $remId,
                rollbackAvailable: $application->rollbackAvailable,
            );
        }

        $this->connection->transactional(function () use ($findingId, $actor, $application, $remId): void {
            $this->findings->markRemediated($findingId, $actor, $application->summary);
            $this->history->complete($remId, RemediationOutcome::FIXED, true, $application->rollbackAvailable, $application->summary, $application->snapshot);
        });

        $this->emit(EventType::RemediationApplied, Severity::Success, 'success', $finding, $actor, $scope, ['changes' => implode('; ', $application->changes)]);

        if ($rescan) {
            $this->rescan($actor);
        }

        return new RemediationOutcome(
            $findingId,
            $finding->checkKey,
            RemediationOutcome::FIXED,
            $application->summary,
            changes: $application->changes,
            remediationId: $remId,
            rollbackAvailable: $application->rollbackAvailable,
        );
    }

    // ---- bulk ------------------------------------------------------

    /**
     * @param list<int> $findingIds the ids the administrator confirmed (safe ones plus any ticked confirmation items)
     */
    public function remediateBulk(array $findingIds, string $actor, string $scope): RemediationBulkResult
    {
        if ($this->remediationLocked()) {
            return RemediationBulkResult::fromOutcomes($scope, []);
        }

        if (!$this->lock->acquire($scope, $actor)) {
            throw new RemediationBusyException();
        }

        try {
            $outcomes = [];

            foreach (array_values(array_unique(array_map('intval', $findingIds))) as $id) {
                $outcomes[] = $this->remediateFinding($id, $actor, rescan: false, scope: $scope);
            }

            // One re-scan for the whole batch (#34): refresh the score and
            // re-sync every finding once, not once per fix.
            $this->rescan($actor);

            $result = RemediationBulkResult::fromOutcomes($scope, $outcomes);

            $this->events->recordEvent(
                EventType::BulkRemediationCompleted,
                $result->failed > 0 || $result->verificationFailed > 0 ? Severity::Warning : Severity::Success,
                $result->failed > 0 ? 'failure' : 'success',
                'remediation',
                \sprintf('Bulk remediation completed by %s: %d fixed, %d failed', $actor, $result->fixed, $result->failed + $result->verificationFailed),
                [
                    'actor' => $actor,
                    'scope' => $scope,
                    'fixed' => $result->fixed,
                    'failed' => $result->failed + $result->verificationFailed,
                    'attempted' => $result->attempted(),
                ],
            );

            return $result;
        } finally {
            $this->lock->release();
        }
    }

    public function isBulkRunning(): bool
    {
        return $this->lock->isHeld();
    }

    // ---- rollback -------------------------------------------------

    public function rollbackFinding(int $findingId, string $actor): RemediationOutcome
    {
        if ($this->remediationLocked()) {
            return new RemediationOutcome($findingId, '', RemediationOutcome::NOT_ELIGIBLE, 'Automatic remediation requires Contao Security Suite Pro.');
        }

        $record = $this->history->lastRollbackable($findingId);

        if (null === $record) {
            return new RemediationOutcome($findingId, '', RemediationOutcome::NOT_ELIGIBLE, 'There is no rollback available for this finding.');
        }

        $handler = $this->registry->handlerByKey($record['handlerKey']);
        $finding = $this->findings->find($findingId);

        if (null === $handler || null === $finding) {
            return new RemediationOutcome($findingId, '', RemediationOutcome::NOT_ELIGIBLE, 'The rollback handler is no longer available.');
        }

        try {
            $handler->rollback($finding, $record['snapshot'], $actor);
        } catch (\Throwable $e) {
            $this->logger?->error('Security Suite remediation rollback failed.', ['finding' => $findingId, 'message' => $e->getMessage()]);

            return new RemediationOutcome($findingId, $finding->checkKey, RemediationOutcome::FAILED, 'The previous configuration could not be restored.');
        }

        $this->findings->reopenAfterRollback($findingId, $actor, 'The applied fix was rolled back.');
        $this->history->markRolledBack($record['id']);
        $this->emit(EventType::RemediationRolledBack, Severity::Warning, 'info', $finding, $actor, 'single', []);
        $this->rescan($actor);

        return new RemediationOutcome($findingId, $finding->checkKey, RemediationOutcome::ROLLED_BACK, 'The previous configuration was restored and the finding was reopened.');
    }

    // ---- internals ----------------------------------------------

    private function rescan(string $actor): void
    {
        try {
            $this->scanRunner->run(ScanTrigger::System, $actor, emitLifecycleEvents: false);
        } catch (\Throwable $e) {
            $this->logger?->warning('Security Suite could not re-scan after remediation.', ['message' => $e->getMessage()]);
        }
    }

    /**
     * @param array<string, scalar|null> $extra
     */
    private function emit(EventType $type, Severity $severity, string $outcome, FindingRecord $finding, string $actor, string $scope, array $extra): void
    {
        $verb = match ($type) {
            EventType::RemediationApplied => 'Security issue fixed automatically',
            EventType::RemediationFailed => 'Automatic remediation failed',
            EventType::RemediationRolledBack => 'Remediation rolled back',
            default => 'Remediation',
        };

        $this->events->recordEvent(
            $type,
            $severity,
            $outcome,
            'remediation',
            \sprintf('%s: %s', $verb, $finding->title),
            array_filter([
                'actor' => $actor,
                'checkKey' => $finding->checkKey,
                'findingId' => $finding->id,
                'scope' => $scope,
                'section' => $finding->category,
                ...$extra,
            ], static fn ($v): bool => null !== $v && '' !== $v),
        );
    }
}
