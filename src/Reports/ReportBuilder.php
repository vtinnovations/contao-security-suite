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

namespace Vtinnovations\ContaoSecuritySuite\Reports;

use Vtinnovations\ContaoSecuritySuite\Clock\Clock;
use Vtinnovations\ContaoSecuritySuite\Csp\SiteRootProvider;
use Vtinnovations\ContaoSecuritySuite\Extensions\DependencyAudit;
use Vtinnovations\ContaoSecuritySuite\Files\FileSecurityScanner;
use Vtinnovations\ContaoSecuritySuite\Headers\HeaderOverview;
use Vtinnovations\ContaoSecuritySuite\Persistence\CspConfigRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\EventCriteria;
use Vtinnovations\ContaoSecuritySuite\Persistence\EventRecord;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRecord;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\ScanRecord;
use Vtinnovations\ContaoSecuritySuite\Persistence\ScanRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingStats;
use Vtinnovations\ContaoSecuritySuite\Persistence\SnapshotRepository;
use Vtinnovations\ContaoSecuritySuite\Security\BackendUserSnapshot;
use Vtinnovations\ContaoSecuritySuite\Security\BackendUserStats;
use Vtinnovations\ContaoSecuritySuite\Settings\SecuritySuiteSettings;
use Vtinnovations\ContaoSecuritySuite\System\SystemOverview;

/**
 * Builds every report from the same persisted sources of truth the Dashboard,
 * Issues, Events and Login Security screens use — no aggregation logic is
 * duplicated in a template and nothing re-runs a scan or hits the network.
 * Every section is pre-aggregated into {@see ReportSection}s.
 */
final class ReportBuilder
{
    public function __construct(
        private readonly ScanRepository $scans,
        private readonly FindingRepository $findings,
        private readonly SecurityEventRepository $events,
        private readonly BackendUserStats $userStats,
        private readonly SiteRootProvider $roots,
        private readonly CspConfigRepository $cspConfigs,
        private readonly SnapshotRepository $snapshots,
        private readonly SystemOverview $system,
        private readonly ComplianceMapper $compliance,
        private readonly SecuritySuiteSettings $settings,
        private readonly Clock $clock,
    ) {
    }

    public function build(ReportRequest $request): ReportView
    {
        $now = $this->clock->now();

        [$title, $sections, $findingsForCompliance] = match ($request->type) {
            ReportType::CurrentSecurity => $this->currentSecurity($request),
            ReportType::Scan => $this->scan($request),
            ReportType::Findings => $this->findingsReport($request),
            ReportType::Events => $this->eventsReport($request),
            ReportType::LoginSecurity => $this->loginSecurity($request),
        };

        return new ReportView(
            type: $request->type,
            title: $title,
            mode: $request->mode,
            period: $request->period,
            generatedAt: $now,
            organisation: $this->settings->organisationLabel(),
            sections: $sections,
            compliance: $request->isExecutive() && ReportType::Events !== $request->type
                ? $this->compliance->forFindings($findingsForCompliance)
                : [],
        );
    }

    // ---- Current Security Report ---------------------------------------

    /**
     * @return array{0: string, 1: list<ReportSection>, 2: list<FindingRecord>}
     */
    private function currentSecurity(ReportRequest $request): array
    {
        $latest = $this->scans->latestCompleted();
        $previous = $this->scans->previousCompleted();
        $stats = $this->findings->stats();
        $open = $this->findings->openFindings();
        $sections = [];

        $sections[] = ReportSection::metrics('score', 'Overall security posture', [
            ['Security score', null !== $latest?->score ? $latest->score.' / 100' : 'not yet scored'],
            ['Change since previous audit', $this->delta($latest?->score, $previous?->score)],
            ['Last audit', $latest?->startedAt->format('d.m.Y H:i') ?? 'never run'],
            ['Checks executed (last audit)', (string) ($latest?->totalChecks ?? 0)],
            ['Open findings', (string) $stats->actionable()],
            ['Critical / High open', $stats->critical.' / '.$stats->high],
        ]);

        if (null !== $latest && [] !== $latest->categoryScores) {
            $rows = [];
            foreach ($latest->categoryScores as $domain => $score) {
                $rows[] = [ucwords(str_replace('_', ' ', $domain)), null === $score ? 'not monitored' : $score.' / 100'];
            }
            $sections[] = ReportSection::table('categories', 'Security score by domain', ['Domain', 'Score'], $rows);
        }

        if (!$request->isExecutive()) {
            $sections[] = $this->findingsTable('open_findings', 'Open findings', \array_slice($open, 0, 200), false);
        } else {
            $priority = array_values(array_filter($open, static fn (FindingRecord $f): bool => \in_array($f->severity->value, ['critical', 'high'], true)));
            $sections[] = $this->findingsTable('priority_findings', 'Critical and high findings', $priority, true);
        }

        // Cross-module posture snapshot.
        $window = $this->clock->now()->modify('-30 days');
        $userSnap = $this->userStats->snapshot();
        $cspManaged = \count($this->cspConfigs->allManaged());
        $rootCount = \count($this->roots->roots());
        $headerSnap = $this->snapshots->allOfKind(HeaderOverview::SNAPSHOT_KIND);
        $fileSnap = $this->snapshots->latest(FileSecurityScanner::SNAPSHOT_KIND);
        $auditSnap = $this->snapshots->latest(DependencyAudit::SNAPSHOT_KIND);

        $sections[] = ReportSection::metrics('posture', 'Control status', [
            ['Website roots', (string) $rootCount],
            ['CSP managed by Security Suite', $cspManaged.' of '.$rootCount.' roots'],
            ['HTTP header audit', [] !== $headerSnap ? 'performed' : 'not performed yet'],
            ['Backend users', $userSnap->available ? (string) $userSnap->total : 'unavailable'],
            ['Administrators without 2FA', $userSnap->available ? (string) $userSnap->activeAdminsWithoutTwoFactor() : 'unavailable'],
            ['2FA coverage (active users)', $userSnap->available ? $userSnap->twoFactorCoveragePercent().'%' : 'unavailable'],
            ['File security scan', null !== $fileSnap ? $fileSnap->status.' ('.$fileSnap->capturedAt->format('d.m.Y').')' : 'not performed yet'],
            ['Dependency vulnerability audit', $this->auditStatusLabel($auditSnap?->status)],
            ['Failed backend logins (30d)', (string) $this->events->countFailedLoginsSince($window)],
        ]);

        $sysReport = $this->system->build();
        $sysRows = [];
        foreach ($sysReport->groups as $facts) {
            foreach ($facts as $fact) {
                if (\in_array($fact->status, ['warning', 'danger'], true)) {
                    $sysRows[] = [$fact->label, $fact->value, ucfirst($fact->status)];
                }
            }
        }
        $sections[] = ReportSection::table('system', 'System configuration attention items', ['Setting', 'Value', 'Status'], $sysRows,
            [] === $sysRows ? 'No system configuration items need attention.' : null);

        $sections[] = $this->recommendationsSection($stats, $userSnap, $auditSnap?->status);

        return ['Current Security Report', $sections, $open];
    }

    // ---- Scan Report --------------------------------------------------

    /**
     * @return array{0: string, 1: list<ReportSection>, 2: list<FindingRecord>}
     */
    private function scan(ReportRequest $request): array
    {
        $scan = null !== $request->scanId ? $this->scans->find($request->scanId) : $this->scans->latestCompleted();

        if (null === $scan) {
            return ['Scan Report', [ReportSection::metrics('none', 'Scan', [['Status', 'No completed scan is available.']])], []];
        }

        $errored = max(0, $scan->totalChecks - $scan->passedChecks - $this->producingChecks($scan));

        $sections = [
            ReportSection::metrics('scan', 'Audit scan #'.$scan->id, [
                ['Started', $scan->startedAt->format('d.m.Y H:i:s')],
                ['Completed', $scan->completedAt?->format('d.m.Y H:i:s') ?? '—'],
                ['Duration', null !== $scan->durationMs ? $scan->durationMs.' ms' : '—'],
                ['Trigger', $scan->triggeredBy->value],
                ['Score', null !== $scan->score ? $scan->score.' / 100' : 'not scored'],
                ['Checks executed', (string) $scan->totalChecks],
                ['Passed', (string) $scan->passedChecks],
                ['Could not run (errored)', (string) $scan->erroredChecks],
                ['Findings — critical / high / medium / low', \sprintf('%d / %d / %d / %d', $scan->countCritical, $scan->countHigh, $scan->countMedium, $scan->countLow)],
            ]),
        ];

        if ([] !== $scan->categoryScores) {
            $rows = [];
            foreach ($scan->categoryScores as $domain => $score) {
                $rows[] = [ucwords(str_replace('_', ' ', $domain)), null === $score ? 'not monitored' : $score.' / 100'];
            }
            $sections[] = ReportSection::table('cats', 'Score by domain', ['Domain', 'Score'], $rows);
        }

        $scanEvents = $this->events->forScan($scan->id);
        $eventRows = array_map(fn (EventRecord $e): array => [
            $e->lastSeen->format('d.m.Y H:i'),
            $e->type->value,
            $e->severity->value,
            $e->title,
        ], \array_slice($scanEvents, 0, 100));
        $sections[] = ReportSection::table('events', 'Findings detected / resolved by this scan', ['Time', 'Type', 'Severity', 'Detail'], $eventRows,
            [] === $eventRows ? 'This scan recorded no finding transitions.' : null);

        unset($errored);

        return ['Scan Report — #'.$scan->id, $sections, []];
    }

    // ---- Findings Report --------------------------------------------

    /**
     * @return array{0: string, 1: list<ReportSection>, 2: list<FindingRecord>}
     */
    private function findingsReport(ReportRequest $request): array
    {
        $rows = $this->findings->reportRows(
            $request->period->from,
            $request->period->to,
            $request->status,
            $request->severity,
            $request->category,
        );

        $bySeverity = ['critical' => 0, 'high' => 0, 'medium' => 0, 'low' => 0, 'info' => 0];
        foreach ($rows as $f) {
            $tier = match ($f->severity->value) {
                'warning' => 'medium',
                default => $f->severity->value,
            };
            if (isset($bySeverity[$tier])) {
                ++$bySeverity[$tier];
            }
        }

        $sections = [
            ReportSection::metrics('summary', 'Findings in '.$request->period->label(), [
                ['Total in window', (string) \count($rows)],
                ['Critical', (string) $bySeverity['critical']],
                ['High', (string) $bySeverity['high']],
                ['Medium', (string) $bySeverity['medium']],
                ['Low / info', (string) ($bySeverity['low'] + $bySeverity['info'])],
                ['Filters', $this->filterSummary($request)],
            ]),
            $this->findingsTable('findings', 'Findings', $rows, $request->isExecutive()),
        ];

        return ['Findings Report', $sections, $rows];
    }

    // ---- Events Report --------------------------------------------

    /**
     * @return array{0: string, 1: list<ReportSection>, 2: list<FindingRecord>}
     */
    private function eventsReport(ReportRequest $request): array
    {
        $criteria = new EventCriteria(
            range: 'custom',
            from: $request->period->from,
            to: $request->period->to,
            family: $request->family,
            severity: $request->severity,
        );

        $rows = [];
        $byFamily = [];
        $count = 0;

        foreach ($this->events->stream($criteria, 5000) as $event) {
            ++$count;
            $byFamily[$event->type->family()] = ($byFamily[$event->type->family()] ?? 0) + $event->occurrences;

            if (\count($rows) < 500) {
                $rows[] = [
                    $event->lastSeen->format('d.m.Y H:i'),
                    $event->type->value,
                    $event->severity->value,
                    $event->outcome,
                    $this->username($event->username),
                    $this->ip($event->ip),
                    $event->title,
                ];
            }
        }

        arsort($byFamily);
        $familyRows = [];
        foreach ($byFamily as $family => $occurrences) {
            $familyRows[] = [ucfirst($family), (string) $occurrences];
        }

        $sections = [
            ReportSection::metrics('summary', 'Events in '.$request->period->label(), [
                ['Matching events', (string) $count],
                ['Shown below (capped)', (string) \count($rows)],
                ['Filters', $this->filterSummary($request)],
                ['Usernames', $this->settings->reportMaskUsernames() ? 'masked' : 'shown'],
                ['IP addresses', !$this->settings->reportIncludeIps() ? 'omitted' : ($this->settings->maskIps() ? 'masked' : 'shown')],
            ]),
            ReportSection::table('families', 'By category', ['Category', 'Occurrences'], $familyRows),
            ReportSection::table('events', 'Events', ['Time', 'Type', 'Severity', 'Outcome', 'User', 'IP', 'Detail'], $rows),
        ];

        return ['Security Events Report', $sections, []];
    }

    // ---- Login Security Report ----------------------------------

    /**
     * @return array{0: string, 1: list<ReportSection>, 2: list<FindingRecord>}
     */
    private function loginSecurity(ReportRequest $request): array
    {
        $from = $request->period->from;
        $to = $request->period->to;

        $failed = $this->events->countFailedLoginsBetween($from, $to);
        $succeeded = $this->events->countSuccessfulLoginsBetween($from, $to);
        $usernames = $this->events->usernameAttackRows($from);
        $ips = $this->events->ipAttackRows($from);
        $userSnap = $this->userStats->snapshot();

        $usernameRows = array_map(fn (array $r): array => [
            $this->username($r['username']),
            (string) $r['attempts'],
            (string) $r['distinctIps'],
            $r['targetExists'] ? ($r['targetIsAdmin'] ? 'valid administrator' : 'valid user') : 'no such user',
            (new \DateTimeImmutable())->setTimestamp($r['lastSeen'])->format('d.m.Y H:i'),
        ], \array_slice($usernames, 0, 50));

        $ipRows = array_map(fn (array $r): array => [
            $this->ip($r['ip']),
            (string) $r['attempts'],
            (string) $r['distinctUsernames'],
            (new \DateTimeImmutable())->setTimestamp($r['lastSeen'])->format('d.m.Y H:i'),
        ], \array_slice($ips, 0, 50));

        $adminTargeted = \count(array_filter($usernames, static fn (array $r): bool => $r['targetIsAdmin'] && $r['attempts'] >= 10));

        $sections = [
            ReportSection::metrics('summary', 'Backend authentication — '.$request->period->label(), [
                ['Failed logins', (string) $failed],
                ['Successful logins', (string) $succeeded],
                ['Distinct usernames targeted', (string) \count($usernames)],
                ['Distinct source IPs', (string) \count($ips)],
                ['Administrator usernames heavily targeted (≥10)', (string) $adminTargeted],
                ['2FA coverage (active users)', $userSnap->available ? $userSnap->twoFactorCoveragePercent().'%' : 'unavailable'],
                ['Administrators without 2FA', $userSnap->available ? (string) $userSnap->activeAdminsWithoutTwoFactor() : 'unavailable'],
            ]),
            ReportSection::table('usernames', 'Targeted usernames', ['Username', 'Attempts', 'Source IPs', 'Account', 'Last seen'], $usernameRows,
                [] === $usernameRows ? 'No failed backend logins were recorded in this window.' : null),
            ReportSection::table('ips', 'Source IPs', ['IP address', 'Failed logins', 'Usernames tried', 'Last seen'], $ipRows,
                'Geolocation and network (ASN) lookups are deliberately not performed.'),
        ];

        return ['Login Security Report', $sections, []];
    }

    // ---- shared helpers ----------------------------------------

    private function findingsTable(string $key, string $heading, array $rows, bool $executive): ReportSection
    {
        if ($executive) {
            $columns = ['Severity', 'Finding', 'Area', 'Status', 'First detected'];
            $mapped = array_map(static fn (FindingRecord $f): array => [
                ucfirst($f->severity->value),
                $f->title,
                ucwords(str_replace('_', ' ', $f->category)),
                ucfirst(str_replace('_', ' ', $f->status->value)),
                $f->firstDetected->format('d.m.Y'),
            ], $rows);
        } else {
            $columns = ['Severity', 'Finding', 'Check', 'Area', 'Status', 'Affected', 'Remediation', 'First detected', 'Last detected', 'Evidence'];
            $mapped = array_map(static fn (FindingRecord $f): array => [
                ucfirst($f->severity->value),
                $f->title,
                $f->checkKey,
                ucwords(str_replace('_', ' ', $f->category)),
                ucfirst(str_replace('_', ' ', $f->status->value)),
                $f->affectedComponent ?? '',
                $f->remediationType->value,
                $f->firstDetected->format('d.m.Y H:i'),
                $f->lastDetected->format('d.m.Y H:i'),
                implode(' | ', $f->evidence),
            ], $rows);
        }

        return ReportSection::table($key, $heading, $columns, $mapped, [] === $mapped ? 'No matching findings.' : null);
    }

    private function recommendationsSection(FindingStats $stats, BackendUserSnapshot $userSnap, ?string $auditStatus): ReportSection
    {
        $recs = [];

        if ($stats->critical > 0) {
            $recs[] = ['Resolve the '.$stats->critical.' critical finding(s) as the top priority.'];
        }
        if ($stats->high > 0) {
            $recs[] = ['Address the '.$stats->high.' high-severity finding(s).'];
        }
        if ($userSnap->available && $userSnap->activeAdminsWithoutTwoFactor() > 0) {
            $recs[] = ['Enable two-factor authentication for the '.$userSnap->activeAdminsWithoutTwoFactor().' administrator account(s) without it.'];
        }
        if ('vulnerable' === $auditStatus) {
            $recs[] = ['Update the dependencies flagged by the vulnerability audit to a fixed version.'];
        }
        if (\in_array($auditStatus, [null, 'unavailable', 'failed'], true)) {
            $recs[] = ['Run a dependency vulnerability audit from a server with Composer and network access.'];
        }
        if ([] === $recs) {
            $recs[] = ['No priority actions — keep running regular audits and review new findings as they appear.'];
        }

        return ReportSection::table('recommendations', 'Recommended next actions', ['Action'], $recs);
    }

    private function producingChecks(ScanRecord $scan): int
    {
        return $scan->countCritical + $scan->countHigh + $scan->countMedium + $scan->countLow;
    }

    private function delta(?int $current, ?int $previous): string
    {
        if (null === $current || null === $previous) {
            return 'n/a';
        }

        $diff = $current - $previous;

        return ($diff > 0 ? '+' : '').$diff.' points';
    }

    private function auditStatusLabel(?string $status): string
    {
        return match ($status) {
            'clean' => 'no known vulnerabilities',
            'vulnerable' => 'known vulnerabilities present',
            'unavailable', 'failed' => 'could not run — status unknown',
            null => 'not performed yet',
            default => $status,
        };
    }

    private function filterSummary(ReportRequest $request): string
    {
        $parts = array_filter([
            null !== $request->severity ? 'severity='.$request->severity : null,
            null !== $request->status ? 'status='.$request->status : null,
            null !== $request->category ? 'area='.$request->category : null,
            null !== $request->family ? 'category='.$request->family : null,
        ]);

        return [] === $parts ? 'none' : implode(', ', $parts);
    }

    private function username(?string $username): string
    {
        if (null === $username || '' === $username) {
            return '';
        }

        if (!$this->settings->reportMaskUsernames()) {
            return $username;
        }

        return mb_substr($username, 0, 1).str_repeat('*', max(2, mb_strlen($username) - 1));
    }

    private function ip(?string $ip): string
    {
        if (null === $ip || '' === $ip) {
            return '';
        }

        if (!$this->settings->reportIncludeIps()) {
            return '(omitted)';
        }

        if (!$this->settings->maskIps()) {
            return $ip;
        }

        if (str_contains($ip, ':')) {
            return preg_replace('/:[0-9a-f]*:[0-9a-f]*$/i', ':xxxx:xxxx', $ip) ?? $ip;
        }

        return preg_replace('/\.\d+$/', '.x', $ip) ?? $ip;
    }
}
