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

namespace Vtinnovations\ContaoSecuritySuite\Files;

use Vtinnovations\ContaoSecuritySuite\Clock\Clock;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Persistence\SnapshotRepository;

/**
 * Runs the full bounded filesystem audit exactly once per request and caches the
 * result in tl_secsuite_snapshot. Shared by the four file checks (so a scan
 * walks the filesystem a single time) and re-used from the cache by the module
 * screen. The baseline is read but never written here.
 */
final class FileSecurityScanner
{
    public const SNAPSHOT_KIND = 'files.scan';

    private const RECENT_WINDOW_DAYS = 7;

    private ?FileScanResult $result = null;

    public function __construct(
        private readonly FilesystemScanner $scanner,
        private readonly FileThreatAnalyzer $analyzer,
        private readonly FileClassifier $classifier,
        private readonly FileBaselineRepository $baseline,
        private readonly HttpExposureProbe $exposure,
        private readonly SnapshotRepository $snapshots,
        private readonly \Vtinnovations\ContaoSecuritySuite\Settings\SecuritySuiteSettings $settings,
        private readonly Clock $clock,
    ) {
    }

    public function scan(): FileScanResult
    {
        if (null !== $this->result) {
            return $this->result;
        }

        $now = $this->clock->now()->getTimestamp();

        if (!$this->settings->fileScanEnabled()) {
            return $this->result = FileScanResult::disabled($now);
        }

        $scan = $this->scanner->scan();
        /** @var list<ScannedFile> $files */
        $files = $scan['files'];

        $findings = $this->analyzer->analyze($files);
        $findings = $this->resolveExposure($findings);
        $changes = $this->compareToBaseline($files);
        $recent = $this->recentChanges($files);

        $result = new FileScanResult(
            filesScanned: \count($files),
            truncated: (bool) $scan['truncated'],
            unreadable: (int) $scan['skipped'],
            findings: $findings,
            changes: $changes,
            recentChanges: $recent,
            baselineEstablished: $this->baseline->isEstablished(),
            baselineAt: $this->baseline->establishedAt()?->getTimestamp(),
            scannedAt: $now,
        );

        $this->snapshots->store(
            self::SNAPSHOT_KIND,
            '',
            [] === $findings && [] === $changes ? 'clean' : 'attention',
            \sprintf('%d files scanned, %d finding(s), %d change(s) vs. baseline', $result->filesScanned, \count($findings), \count($changes)),
            $result->toArray(),
        );

        return $this->result = $result;
    }

    /**
     * Drop the in-request memo so the next {@see self::scan()} walks the
     * filesystem again. Called after a file has been quarantined or deleted so
     * the remediation verifier and the follow-up scan see the new state.
     */
    public function reset(): void
    {
        $this->result = null;
    }

    public function cached(): ?FileScanResult
    {
        $snapshot = $this->snapshots->latest(self::SNAPSHOT_KIND);

        return null !== $snapshot ? FileScanResult::fromArray($snapshot->payload) : null;
    }

    /**
     * @return list<ScannedFile>
     */
    public function scannedFiles(): array
    {
        return $this->scanner->scan()['files'];
    }

    /**
     * @param list<FileFinding> $findings
     *
     * @return list<FileFinding>
     */
    private function resolveExposure(array $findings): array
    {
        $sensitivePublic = [];

        foreach ($findings as $finding) {
            if (FileFinding::KIND_SENSITIVE === $finding->kind && preg_match('#^(public|web)/#', $finding->path)) {
                $sensitivePublic[] = $finding->path;
            }
        }

        if ([] === $sensitivePublic) {
            return $findings;
        }

        $reachable = $this->exposure->check($sensitivePublic);

        return array_map(static function (FileFinding $finding) use ($reachable): FileFinding {
            if (!\array_key_exists($finding->path, $reachable)) {
                return $finding;
            }

            $state = $reachable[$finding->path];
            $severity = true === $state ? Severity::Critical : $finding->severity;
            $detail = match ($state) {
                true => $finding->detail.' — CONFIRMED reachable over HTTP.',
                false => $finding->detail.' — not reachable over HTTP in this check (still move it out of the web root).',
                default => $finding->detail,
            };

            return new FileFinding($finding->kind, $severity, $finding->path, $detail, $state);
        }, $findings);
    }

    /**
     * @param list<ScannedFile> $files
     *
     * @return list<FileChange>
     */
    private function compareToBaseline(array $files): array
    {
        if (!$this->baseline->isEstablished()) {
            return [];
        }

        $baseline = $this->baseline->all();
        $seen = [];
        $changes = [];

        foreach ($files as $file) {
            if (!$this->classifier->belongsInBaseline($file)) {
                continue;
            }

            $seen[$file->path] = true;
            $entry = $baseline[$file->path] ?? null;

            if (null === $entry) {
                $changes[] = new FileChange(FileChange::ADDED, $file->path, $this->classifier->classify($file), $file->modifiedAt);

                continue;
            }

            if ($entry->hash !== (string) $file->hash || $entry->size !== $file->size) {
                $changes[] = new FileChange(FileChange::CHANGED, $file->path, $entry->classification, $file->modifiedAt);
            }
        }

        foreach ($baseline as $path => $entry) {
            if (!isset($seen[$path])) {
                $changes[] = new FileChange(FileChange::REMOVED, $path, $entry->classification, null);
            }
        }

        return $changes;
    }

    /**
     * @param list<ScannedFile> $files
     *
     * @return list<array{path: string, modifiedAt: int, classification: string}>
     */
    private function recentChanges(array $files): array
    {
        $cutoff = $this->clock->now()->modify('-'.self::RECENT_WINDOW_DAYS.' days')->getTimestamp();
        $recent = [];

        foreach ($files as $file) {
            $classification = $this->classifier->classify($file);

            if ($file->modifiedAt >= $cutoff && \in_array($classification, [FileClassifier::APPLICATION, FileClassifier::MANIFEST], true)) {
                $recent[] = ['path' => $file->path, 'modifiedAt' => $file->modifiedAt, 'classification' => $classification];
            }
        }

        usort($recent, static fn (array $a, array $b): int => $b['modifiedAt'] <=> $a['modifiedAt']);

        return \array_slice($recent, 0, 60);
    }
}
