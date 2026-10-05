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

namespace Vtinnovations\ContaoSecuritySuite\Persistence;

use Doctrine\DBAL\ArrayParameterType;
use Doctrine\DBAL\Connection;
use Psr\Log\LoggerInterface;
use Vtinnovations\ContaoSecuritySuite\Clock\Clock;
use Vtinnovations\ContaoSecuritySuite\Enum\FindingHistoryAction;
use Vtinnovations\ContaoSecuritySuite\Enum\FindingStatus;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;

/**
 * Read/write access to persisted findings (tl_secsuite_finding), one row per
 * stable check key.
 *
 * Lifecycle on {@see self::syncFromScan()}:
 *  - key seen for the first time      -> insert, status open, firstDetected = lastDetected = now
 *  - key already open                 -> update lastDetected (firstDetected untouched)
 *  - key was resolved and recurs      -> reopen: status open, resolvedAt cleared, firstDetected kept
 *  - open key not in this scan        -> resolve: status resolved, resolvedAt = now
 *
 * Findings a person has set to Ignored or Risk-accepted are left alone by scans.
 * A risk acceptance with a lapsed expiry date is swept back to Open by
 * {@see self::expireLapsedRiskAcceptances()} (called by the scan runner and the
 * Issues screen) so it becomes attention-worthy again.
 *
 * Every meaningful transition is appended to {@see FindingHistoryRepository}.
 */
final class FindingRepository
{
    private const TABLE = 'tl_secsuite_finding';

    /** How long a written-but-unobserved fix is shown as "remediation pending". */
    private const PENDING_WINDOW_SECONDS = 86400;

    private ?bool $available = null;

    public function __construct(
        private readonly Connection $connection,
        private readonly Clock $clock,
        private readonly ?FindingHistoryRepository $history = null,
        private readonly ?LoggerInterface $logger = null,
    ) {
    }

    /**
     * @param list<FindingInput> $found
     */
    public function syncFromScan(array $found, int $scanId): FindingSyncResult
    {
        $now = $this->clock->now()->getTimestamp();
        $opened = [];
        $reopened = [];

        $existing = $this->indexByKey();
        $seenKeys = [];

        foreach ($found as $input) {
            $seenKeys[] = $input->checkKey;
            $row = $existing[$input->checkKey] ?? null;
            $evidence = json_encode(array_values($input->evidence), JSON_UNESCAPED_SLASHES) ?: '[]';

            if (null === $row) {
                $this->connection->insert(self::TABLE, [
                    'tstamp' => $now,
                    'checkKey' => $input->checkKey,
                    'category' => $input->category,
                    'severity' => $input->severity->value,
                    'status' => FindingStatus::Open->value,
                    'title' => mb_substr($input->title, 0, 255),
                    'summary' => $input->summary,
                    'evidence' => $evidence,
                    'affectedComponent' => $input->affectedComponent,
                    'remediationType' => $input->remediationType->value,
                    'scoreWeight' => $input->scoreWeight,
                    'firstDetected' => $now,
                    'lastDetected' => $now,
                    'resolvedAt' => null,
                    'lastScanId' => $scanId,
                ]);
                $opened[] = $input->checkKey;
                $this->history?->record(
                    (int) $this->connection->lastInsertId(),
                    $input->checkKey,
                    FindingHistoryAction::Detected,
                    null,
                    FindingStatus::Open->value,
                    $input->severity->value,
                    'scan',
                    null,
                    $scanId,
                );

                continue;
            }

            $status = FindingStatus::tryFrom((string) $row['status']) ?? FindingStatus::Open;

            // Leave a person's manual decision (ignored / risk accepted) intact,
            // but keep the finding's descriptive fields current.
            if ($status->isManual()) {
                $this->connection->update(self::TABLE, [
                    'tstamp' => $now,
                    'severity' => $input->severity->value,
                    'title' => mb_substr($input->title, 0, 255),
                    'summary' => $input->summary,
                    'evidence' => $evidence,
                    'lastDetected' => $now,
                    'lastScanId' => $scanId,
                ], ['id' => (int) $row['id']]);

                continue;
            }

            $wasResolved = FindingStatus::Resolved === $status;

            // A fix that is written but not yet observable stays "remediation pending" for a day
            // (a .user.ini cache window, an env file read at boot). If the scans still see the
            // condition after that, the fix did not take effect and the finding is simply open again.
            $keepPending = FindingStatus::RemediationPending === $status
                && null !== $row['statusChangedAt']
                && ($now - (int) $row['statusChangedAt']) < self::PENDING_WINDOW_SECONDS;

            $this->connection->update(self::TABLE, [
                'tstamp' => $now,
                'category' => $input->category,
                'severity' => $input->severity->value,
                'status' => $keepPending ? FindingStatus::RemediationPending->value : FindingStatus::Open->value,
                'title' => mb_substr($input->title, 0, 255),
                'summary' => $input->summary,
                'evidence' => $evidence,
                'affectedComponent' => $input->affectedComponent,
                'remediationType' => $input->remediationType->value,
                'scoreWeight' => $input->scoreWeight,
                'lastDetected' => $now,
                'resolvedAt' => null,
                'lastScanId' => $scanId,
            ], ['id' => (int) $row['id']]);

            if ($wasResolved) {
                $reopened[] = $input->checkKey;
                $this->history?->record(
                    (int) $row['id'],
                    $input->checkKey,
                    FindingHistoryAction::Reopened,
                    FindingStatus::Resolved->value,
                    FindingStatus::Open->value,
                    $input->severity->value,
                    'scan',
                    null,
                    $scanId,
                );
            }
        }

        $resolved = $this->resolveMissing($seenKeys, $scanId, $now);

        return new FindingSyncResult($opened, $reopened, $resolved);
    }

    /**
     * Move risk acceptances whose expiry date has passed back to Open, so they
     * become attention-worthy again instead of silently staying accepted.
     *
     * @return list<array{id: int, checkKey: string, severity: string, title: string}>
     */
    public function expireLapsedRiskAcceptances(\DateTimeImmutable $now): array
    {
        if (!$this->isAvailable()) {
            return [];
        }

        try {
            $rows = $this->connection->fetchAllAssociative(
                'SELECT id, checkKey, severity, title FROM '.self::TABLE
                .' WHERE status = :status AND riskAcceptedUntil IS NOT NULL AND riskAcceptedUntil <= :now',
                ['status' => FindingStatus::RiskAccepted->value, 'now' => $now->getTimestamp()],
            );
        } catch (\Throwable $e) {
            $this->fail('expireLapsedRiskAcceptances', $e);

            return [];
        }

        $expired = [];

        foreach ($rows as $row) {
            $this->connection->update(self::TABLE, [
                'tstamp' => $now->getTimestamp(),
                'status' => FindingStatus::Open->value,
                'statusChangedAt' => $now->getTimestamp(),
                'statusActor' => null,
            ], ['id' => (int) $row['id']]);

            $this->history?->record(
                (int) $row['id'],
                (string) $row['checkKey'],
                FindingHistoryAction::RiskAcceptanceExpired,
                FindingStatus::RiskAccepted->value,
                FindingStatus::Open->value,
                (string) $row['severity'],
                'system',
                'Risk acceptance expiry date reached',
                null,
            );

            $expired[] = [
                'id' => (int) $row['id'],
                'checkKey' => (string) $row['checkKey'],
                'severity' => (string) $row['severity'],
                'title' => (string) $row['title'],
            ];
        }

        return $expired;
    }

    /**
     * Apply an administrator decision (ignore / accept risk) or a manual reopen.
     * Returns the updated record, or null when the finding does not exist.
     */
    public function applyManualStatus(
        int $findingId,
        FindingStatus $to,
        string $actor,
        ?string $reason,
        ?\DateTimeImmutable $riskAcceptedUntil = null,
    ): ?FindingRecord {
        $current = $this->find($findingId);

        if (null === $current) {
            return null;
        }

        $now = $this->clock->now()->getTimestamp();

        [$action, $data] = match ($to) {
            FindingStatus::Ignored => [FindingHistoryAction::Ignored, [
                'status' => FindingStatus::Ignored->value,
                'statusReason' => $this->clip($reason),
                'riskAcceptedUntil' => null,
            ]],
            FindingStatus::RiskAccepted => [FindingHistoryAction::RiskAccepted, [
                'status' => FindingStatus::RiskAccepted->value,
                'statusReason' => $this->clip($reason),
                'riskAcceptedUntil' => $riskAcceptedUntil?->getTimestamp(),
            ]],
            FindingStatus::Open => [FindingHistoryAction::ReopenedManually, [
                'status' => FindingStatus::Open->value,
                'statusReason' => $this->clip($reason),
                'riskAcceptedUntil' => null,
            ]],
            default => throw new \InvalidArgumentException('Unsupported manual status: '.$to->value),
        };

        $this->connection->update(self::TABLE, [
            'tstamp' => $now,
            'statusActor' => mb_substr($actor, 0, 64),
            'statusChangedAt' => $now,
            ...$data,
        ], ['id' => $findingId]);

        $this->history?->record(
            $findingId,
            $current->checkKey,
            $action,
            $current->status->value,
            $data['status'],
            $current->severity->value,
            $actor,
            $this->clip($reason),
            null,
        );

        return $this->find($findingId);
    }

    public function find(int $findingId): ?FindingRecord
    {
        if (!$this->isAvailable()) {
            return null;
        }

        try {
            $row = $this->connection->fetchAssociative('SELECT * FROM '.self::TABLE.' WHERE id = :id', ['id' => $findingId]);
        } catch (\Throwable $e) {
            $this->fail('find', $e);

            return null;
        }

        return false === $row ? null : FindingRecord::fromRow($row);
    }

    /**
     * Server-side filtered, sorted, paginated finding list for the Issues
     * screen. All ordering and filtering is bounded by {@see FindingCriteria}.
     *
     * @return ResultPage<FindingRecord>
     */
    public function query(FindingCriteria $criteria): ResultPage
    {
        if (!$this->isAvailable()) {
            return new ResultPage([], 0, $criteria->page, $criteria->perPage);
        }

        [$where, $params, $types] = $this->buildWhere($criteria);

        try {
            $total = (int) $this->connection->fetchOne(
                'SELECT COUNT(*) FROM '.self::TABLE.$where,
                $params,
                $types,
            );

            $rows = $this->connection->fetchAllAssociative(
                'SELECT * FROM '.self::TABLE.$where.' ORDER BY '.$this->orderBy($criteria->sort)
                .' LIMIT '.$criteria->perPage.' OFFSET '.max(0, ($criteria->page - 1) * $criteria->perPage),
                $params,
                $types,
            );
        } catch (\Throwable $e) {
            $this->fail('query', $e);

            return new ResultPage([], 0, $criteria->page, $criteria->perPage);
        }

        return new ResultPage(array_map(FindingRecord::fromRow(...), $rows), $total, $criteria->page, $criteria->perPage);
    }

    /**
     * Distinct finding categories currently present, for the filter dropdown.
     *
     * @return list<string>
     */
    public function categoriesInUse(): array
    {
        if (!$this->isAvailable()) {
            return [];
        }

        try {
            $rows = $this->connection->fetchFirstColumn('SELECT DISTINCT category FROM '.self::TABLE.' ORDER BY category');
        } catch (\Throwable $e) {
            $this->fail('categoriesInUse', $e);

            return [];
        }

        return array_values(array_filter(array_map(strval(...), $rows), static fn (string $c): bool => '' !== $c));
    }

    /**
     * The shared finding counts used by both the dashboard and the Issues
     * screen (#12).
     */
    public function stats(): FindingStats
    {
        if (!$this->isAvailable()) {
            return FindingStats::empty();
        }

        try {
            $rows = $this->connection->fetchAllAssociative('SELECT status, severity, COUNT(*) AS n FROM '.self::TABLE.' GROUP BY status, severity');
        } catch (\Throwable $e) {
            $this->fail('stats', $e);

            return FindingStats::empty();
        }

        $tier = ['critical' => 0, 'high' => 0, 'medium' => 0, 'low' => 0];
        $status = ['open' => 0, 'remediation_pending' => 0, 'resolved' => 0, 'ignored' => 0, 'risk_accepted' => 0];

        foreach ($rows as $row) {
            $n = (int) $row['n'];
            $s = (string) $row['status'];

            if (isset($status[$s])) {
                $status[$s] += $n;
            }

            if ('open' === $s || 'remediation_pending' === $s) {
                $severity = Severity::tryFrom((string) $row['severity']) ?? Severity::Info;
                $tier[$this->tier($severity)] += $n;
            }
        }

        return new FindingStats(
            critical: $tier['critical'],
            high: $tier['high'],
            medium: $tier['medium'],
            low: $tier['low'],
            open: $status['open'],
            remediationPending: $status['remediation_pending'],
            resolved: $status['resolved'],
            ignored: $status['ignored'],
            riskAccepted: $status['risk_accepted'],
        );
    }

    /**
     * Open findings, most severe first, then most recently seen.
     *
     * @return list<FindingRecord>
     */
    public function openFindings(): array
    {
        if (!$this->isAvailable()) {
            return [];
        }

        try {
            $rows = $this->connection->fetchAllAssociative(
                'SELECT * FROM '.self::TABLE.' WHERE status = :open OR status = :pending',
                ['open' => FindingStatus::Open->value, 'pending' => FindingStatus::RemediationPending->value],
            );
        } catch (\Throwable $e) {
            $this->fail('openFindings', $e);

            return [];
        }

        $findings = array_map(FindingRecord::fromRow(...), $rows);

        usort($findings, static function (FindingRecord $a, FindingRecord $b): int {
            return $b->severity->rank() <=> $a->severity->rank()
                ?: $b->lastDetected->getTimestamp() <=> $a->lastDetected->getTimestamp();
        });

        return array_values($findings);
    }

    /**
     * Open-finding counts by dashboard severity tier.
     *
     * @return array{critical: int, high: int, medium: int, low: int}
     */
    public function openSeverityCounts(): array
    {
        return $this->stats()->severityTiers();
    }

    /**
     * Findings relevant to a report window: detected at some point within it (or
     * still active during it). Bounded by a hard cap so a report query is never
     * unbounded.
     *
     * @return list<FindingRecord>
     */
    public function reportRows(
        \DateTimeImmutable $from,
        \DateTimeImmutable $to,
        ?string $status = null,
        ?string $severity = null,
        ?string $category = null,
        int $cap = 2000,
    ): array {
        if (!$this->isAvailable()) {
            return [];
        }

        $where = ['firstDetected <= :to', '(lastDetected >= :from OR resolvedAt >= :from OR resolvedAt IS NULL)'];
        $params = ['from' => $from->getTimestamp(), 'to' => $to->getTimestamp()];
        $types = [];

        if (null !== $status && 'all' !== $status) {
            $where[] = 'open' === $status ? "(status = 'open' OR status = 'remediation_pending')" : 'status = :status';
            if ('open' !== $status) {
                $params['status'] = $status;
            }
        }

        if (null !== $severity) {
            $values = match ($severity) {
                'medium' => ['medium', 'warning'],
                default => [$severity],
            };
            $where[] = 'severity IN (:severities)';
            $params['severities'] = $values;
            $types['severities'] = ArrayParameterType::STRING;
        }

        if (null !== $category) {
            $where[] = 'category = :category';
            $params['category'] = $category;
        }

        try {
            $rows = $this->connection->fetchAllAssociative(
                'SELECT * FROM '.self::TABLE.' WHERE '.implode(' AND ', $where)
                .' ORDER BY '.$this->orderBy('severity').' LIMIT '.max(1, min($cap, 5000)),
                $params,
                $types,
            );
        } catch (\Throwable $e) {
            $this->fail('reportRows', $e);

            return [];
        }

        return array_map(FindingRecord::fromRow(...), $rows);
    }

    /**
     * Mark a finding resolved because the Security Suite remediated the
     * underlying condition and re-verification confirmed it. Records a
     * {@see FindingHistoryAction::Remediated} history row. Idempotent — a
     * finding that is not open is left unchanged.
     */
    public function markRemediated(int $findingId, string $actor, ?string $summary): ?FindingRecord
    {
        $current = $this->find($findingId);

        if (null === $current) {
            return null;
        }

        if (!$current->isOpen()) {
            return $current;
        }

        $now = $this->clock->now()->getTimestamp();

        $this->connection->update(self::TABLE, [
            'tstamp' => $now,
            'status' => FindingStatus::Resolved->value,
            'resolvedAt' => $now,
            'statusActor' => mb_substr($actor, 0, 64),
            'statusChangedAt' => $now,
            'statusReason' => $this->clip($summary),
        ], ['id' => $findingId]);

        $this->history?->record(
            $findingId,
            $current->checkKey,
            FindingHistoryAction::Remediated,
            $current->status->value,
            FindingStatus::Resolved->value,
            $current->severity->value,
            $actor,
            $this->clip($summary),
            null,
        );

        return $this->find($findingId);
    }

    /**
     * The fix was written and read back correctly but its effect on the running process cannot be
     * observed yet. The finding is NOT resolved: it moves to "remediation pending" and the next
     * scan resolves it once the check sees the new state (or leaves it open if it does not).
     */
    public function markRemediationPending(int $findingId, string $actor, ?string $summary): ?FindingRecord
    {
        $current = $this->find($findingId);

        if (null === $current || !$current->isOpen()) {
            return $current;
        }

        $now = $this->clock->now()->getTimestamp();

        $this->connection->update(self::TABLE, [
            'tstamp' => $now,
            'status' => FindingStatus::RemediationPending->value,
            'statusActor' => mb_substr($actor, 0, 64),
            'statusChangedAt' => $now,
            'statusReason' => $this->clip($summary),
        ], ['id' => $findingId]);

        $this->history?->record(
            $findingId,
            $current->checkKey,
            FindingHistoryAction::RemediationPending,
            $current->status->value,
            FindingStatus::RemediationPending->value,
            $current->severity->value,
            $actor,
            $this->clip($summary),
            null,
        );

        return $this->find($findingId);
    }

    /**
     * Record that an automatic remediation attempt on a finding failed (or
     * could not be verified). The finding stays open; a history row is added.
     */
    public function recordRemediationFailure(int $findingId, string $actor, string $reason): void
    {
        $current = $this->find($findingId);

        if (null === $current) {
            return;
        }

        $this->history?->record(
            $findingId,
            $current->checkKey,
            FindingHistoryAction::RemediationAttemptFailed,
            $current->status->value,
            $current->status->value,
            $current->severity->value,
            $actor,
            $this->clip($reason),
            null,
        );
    }

    /**
     * Re-open a finding because a remediation was rolled back. Records a
     * {@see FindingHistoryAction::RemediationRolledBack} row.
     */
    public function reopenAfterRollback(int $findingId, string $actor, ?string $reason): ?FindingRecord
    {
        $current = $this->find($findingId);

        if (null === $current) {
            return null;
        }

        $now = $this->clock->now()->getTimestamp();

        $this->connection->update(self::TABLE, [
            'tstamp' => $now,
            'status' => FindingStatus::Open->value,
            'resolvedAt' => null,
            'statusActor' => mb_substr($actor, 0, 64),
            'statusChangedAt' => $now,
            'statusReason' => $this->clip($reason),
        ], ['id' => $findingId]);

        $this->history?->record(
            $findingId,
            $current->checkKey,
            FindingHistoryAction::RemediationRolledBack,
            $current->status->value,
            FindingStatus::Open->value,
            $current->severity->value,
            $actor,
            $this->clip($reason),
            null,
        );

        return $this->find($findingId);
    }

    /**
     * Delete resolved-finding rows whose resolution is older than the cutoff.
     * Open / ignored / risk-accepted findings are never deleted. Used by the
     * finding-history retention service.
     */
    public function purgeResolvedOlderThan(\DateTimeImmutable $cutoff): int
    {
        if (!$this->isAvailable()) {
            return 0;
        }

        try {
            return (int) $this->connection->executeStatement(
                'DELETE FROM '.self::TABLE." WHERE status = 'resolved' AND resolvedAt IS NOT NULL AND resolvedAt < :cutoff",
                ['cutoff' => $cutoff->getTimestamp()],
            );
        } catch (\Throwable $e) {
            $this->fail('purgeResolvedOlderThan', $e);

            return 0;
        }
    }

    /**
     * @param list<string> $seenKeys
     *
     * @return list<string> resolved check keys
     */
    private function resolveMissing(array $seenKeys, int $scanId, int $now): array
    {
        $stillOpen = $this->connection->fetchAllAssociative(
            'SELECT id, checkKey, severity FROM '.self::TABLE.' WHERE status = :open OR status = :pending',
            ['open' => FindingStatus::Open->value, 'pending' => FindingStatus::RemediationPending->value],
        );

        $resolved = [];

        foreach ($stillOpen as $row) {
            if (\in_array($row['checkKey'], $seenKeys, true)) {
                continue;
            }

            $this->connection->update(self::TABLE, [
                'tstamp' => $now,
                'status' => FindingStatus::Resolved->value,
                'resolvedAt' => $now,
                'lastScanId' => $scanId,
            ], ['id' => (int) $row['id']]);

            $this->history?->record(
                (int) $row['id'],
                (string) $row['checkKey'],
                FindingHistoryAction::Resolved,
                FindingStatus::Open->value,
                FindingStatus::Resolved->value,
                (string) $row['severity'],
                'scan',
                null,
                $scanId,
            );

            $resolved[] = (string) $row['checkKey'];
        }

        return $resolved;
    }

    /**
     * @return array{0: string, 1: array<string, mixed>, 2: array<string, mixed>}
     */
    private function buildWhere(FindingCriteria $criteria): array
    {
        $clauses = [];
        $params = [];
        $types = [];

        $statuses = $criteria->statusColumnValues();
        if ([] !== $statuses) {
            $clauses[] = 'status IN (:statuses)';
            $params['statuses'] = $statuses;
            $types['statuses'] = ArrayParameterType::STRING;
        }

        $severities = $criteria->severityColumnValues();
        if ([] !== $severities) {
            $clauses[] = 'severity IN (:severities)';
            $params['severities'] = $severities;
            $types['severities'] = ArrayParameterType::STRING;
        }

        if (null !== $criteria->category) {
            $clauses[] = 'category = :category';
            $params['category'] = $criteria->category;
        }

        if (null !== $criteria->search) {
            $clauses[] = "(title LIKE :search ESCAPE '\\' OR summary LIKE :search ESCAPE '\\' OR affectedComponent LIKE :search ESCAPE '\\' OR checkKey LIKE :search ESCAPE '\\')";
            $params['search'] = '%'.self::escapeLike($criteria->search).'%';
        }

        return [[] === $clauses ? '' : ' WHERE '.implode(' AND ', $clauses), $params, $types];
    }

    private function orderBy(string $sort): string
    {
        $rank = "CASE severity WHEN 'critical' THEN 6 WHEN 'high' THEN 5 WHEN 'warning' THEN 4 WHEN 'medium' THEN 4 WHEN 'low' THEN 2 WHEN 'info' THEN 1 ELSE 0 END";

        return match ($sort) {
            'newest' => 'firstDetected DESC, id DESC',
            'oldest' => 'firstDetected ASC, id ASC',
            'last_detected' => 'lastDetected DESC, id DESC',
            'title' => 'title ASC, id ASC',
            default => $rank.' DESC, lastDetected DESC, id DESC',
        };
    }

    /**
     * @return array<string, array<string, mixed>>
     */
    private function indexByKey(): array
    {
        $rows = $this->connection->fetchAllAssociative('SELECT * FROM '.self::TABLE);
        $indexed = [];

        foreach ($rows as $row) {
            $indexed[(string) $row['checkKey']] = $row;
        }

        return $indexed;
    }

    private function tier(Severity $severity): string
    {
        return match ($severity) {
            Severity::Critical => 'critical',
            Severity::High => 'high',
            Severity::Warning, Severity::Medium => 'medium',
            default => 'low',
        };
    }

    private function clip(?string $reason): ?string
    {
        $reason = null !== $reason ? trim($reason) : null;

        return null !== $reason && '' !== $reason ? mb_substr($reason, 0, 2000) : null;
    }

    private static function escapeLike(string $value): string
    {
        return str_replace(['\\', '%', '_'], ['\\\\', '\\%', '\\_'], $value);
    }

    public function isAvailable(): bool
    {
        if (null !== $this->available) {
            return $this->available;
        }

        try {
            return $this->available = $this->connection->createSchemaManager()->tablesExist([self::TABLE]);
        } catch (\Throwable) {
            return $this->available = false;
        }
    }

    private function fail(string $operation, \Throwable $e): void
    {
        $this->logger?->warning('Security Suite finding store read failed.', [
            'operation' => $operation,
            'message' => $e->getMessage(),
        ]);
    }
}
