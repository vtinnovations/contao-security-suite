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

/**
 * The outcome of one bounded filesystem audit: the files examined, the cautious
 * findings, the differences from the integrity baseline, and the recent
 * modifications. Serialisable so the module screen can read the last scan
 * without re-walking the filesystem.
 */
final readonly class FileScanResult
{
    /**
     * @param list<FileFinding>            $findings
     * @param list<FileChange>             $changes    vs. the integrity baseline
     * @param list<array{path: string, modifiedAt: int, classification: string}> $recentChanges
     */
    public function __construct(
        public int $filesScanned,
        public bool $truncated,
        public int $unreadable,
        public array $findings,
        public array $changes,
        public array $recentChanges,
        public bool $baselineEstablished,
        public ?int $baselineAt,
        public int $scannedAt,
        public bool $disabled = false,
    ) {
    }

    public static function disabled(int $scannedAt): self
    {
        return new self(0, false, 0, [], [], [], false, null, $scannedAt, true);
    }

    public function hasBaseline(): bool
    {
        return $this->baselineEstablished;
    }

    /**
     * @return list<FileFinding>
     */
    public function findingsOfKind(string $kind): array
    {
        return array_values(array_filter($this->findings, static fn (FileFinding $f): bool => $f->kind === $kind));
    }

    /**
     * @return list<FileChange>
     */
    public function changesOfType(string $type): array
    {
        return array_values(array_filter($this->changes, static fn (FileChange $c): bool => $c->type === $type));
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'filesScanned' => $this->filesScanned,
            'truncated' => $this->truncated,
            'unreadable' => $this->unreadable,
            'findings' => array_map(static fn (FileFinding $f): array => $f->toArray(), $this->findings),
            'changes' => array_map(static fn (FileChange $c): array => $c->toArray(), $this->changes),
            'recentChanges' => $this->recentChanges,
            'baselineEstablished' => $this->baselineEstablished,
            'baselineAt' => $this->baselineAt,
            'scannedAt' => $this->scannedAt,
            'disabled' => $this->disabled,
        ];
    }

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        return new self(
            filesScanned: (int) ($data['filesScanned'] ?? 0),
            truncated: (bool) ($data['truncated'] ?? false),
            unreadable: (int) ($data['unreadable'] ?? 0),
            findings: array_map([FileFinding::class, 'fromArray'], (array) ($data['findings'] ?? [])),
            changes: array_map([FileChange::class, 'fromArray'], (array) ($data['changes'] ?? [])),
            recentChanges: array_values((array) ($data['recentChanges'] ?? [])),
            baselineEstablished: (bool) ($data['baselineEstablished'] ?? false),
            baselineAt: isset($data['baselineAt']) ? (int) $data['baselineAt'] : null,
            scannedAt: (int) ($data['scannedAt'] ?? 0),
            disabled: (bool) ($data['disabled'] ?? false),
        );
    }
}
