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

namespace Vtinnovations\ContaoSecuritySuite\Extensions;

use Vtinnovations\ContaoSecuritySuite\Clock\Clock;
use Vtinnovations\ContaoSecuritySuite\Enum\EventType;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\SnapshotRepository;
use Vtinnovations\ContaoSecuritySuite\Settings\SecuritySuiteSettings;

/**
 * Runs the Composer dependency audit once per request, caches the report in
 * tl_secsuite_snapshot, and records the meaningful security events
 * (audit completed; a newly seen vulnerable package). Shared by the Extensions
 * checks and re-read from the cache by the module screen.
 */
final class DependencyAudit
{
    public const SNAPSHOT_KIND = 'extensions.audit';

    private ?AuditReport $report = null;

    public function __construct(
        private readonly ComposerAuditRunner $runner,
        private readonly SnapshotRepository $snapshots,
        private readonly SecurityEventRepository $events,
        private readonly SecuritySuiteSettings $settings,
        private readonly Clock $clock,
    ) {
    }

    public function run(): AuditReport
    {
        if (null !== $this->report) {
            return $this->report;
        }

        if (!$this->settings->advisoryChecksEnabled()) {
            $report = AuditReport::disabled($this->clock->now()->getTimestamp());
            $this->snapshots->store(self::SNAPSHOT_KIND, '', AuditReport::DISABLED, $report->message, $report->toArray());

            return $this->report = $report;
        }

        $previous = $this->cached();
        $report = $this->runner->run($this->clock->now()->getTimestamp(), $this->settings->advisoryNetworkEnabled());

        $status = match ($report->status) {
            AuditReport::COMPLETED => $report->hasVulnerabilities() ? 'vulnerable' : 'clean',
            default => $report->status,
        };

        $this->snapshots->store(
            self::SNAPSHOT_KIND,
            '',
            $status,
            $report->ran()
                ? \sprintf('%d advisory/advisories affecting installed packages', \count($report->advisories))
                : $report->message,
            $report->toArray(),
        );

        if ($report->ran()) {
            $this->emitEvents($report, $previous);
        }

        return $this->report = $report;
    }

    public function cached(): ?AuditReport
    {
        $snapshot = $this->snapshots->latest(self::SNAPSHOT_KIND);

        return null !== $snapshot ? AuditReport::fromArray($snapshot->payload) : null;
    }

    public function lastRunAt(): ?\DateTimeImmutable
    {
        return $this->snapshots->latest(self::SNAPSHOT_KIND)?->capturedAt;
    }

    private function emitEvents(AuditReport $report, ?AuditReport $previous): void
    {
        $this->events->recordEvent(
            EventType::DependencyAuditCompleted,
            $report->hasVulnerabilities() ? Severity::High : Severity::Info,
            $report->hasVulnerabilities() ? 'failure' : 'success',
            'extensions',
            \sprintf('Dependency vulnerability audit completed: %d advisory/advisories', \count($report->advisories)),
            ['advisories' => \count($report->advisories)],
        );

        $known = [];
        foreach ($previous?->advisories ?? [] as $advisory) {
            $known[$advisory->advisoryId] = true;
        }

        foreach ($report->advisories as $advisory) {
            if (isset($known[$advisory->advisoryId])) {
                continue;
            }

            $this->events->recordEvent(
                EventType::VulnerablePackageDetected,
                $advisory->severityEnum(),
                'failure',
                'extensions',
                \sprintf('Vulnerable package detected: %s (%s)', $advisory->packageName, $advisory->cve ?? $advisory->advisoryId),
                ['package' => $advisory->packageName, 'advisory' => $advisory->advisoryId, 'cve' => $advisory->cve],
            );
        }
    }
}
