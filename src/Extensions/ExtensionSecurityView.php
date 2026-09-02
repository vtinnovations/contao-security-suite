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

/**
 * Everything the Extensions screen renders: the installed Contao extensions and
 * dependencies (separately), the last dependency-audit report, abandoned
 * packages and the Composer integrity signals.
 */
final readonly class ExtensionSecurityView
{
    /**
     * @param list<PackageRecord> $contaoExtensions
     * @param list<PackageRecord> $dependencies
     * @param list<PackageRecord> $abandoned
     */
    public function __construct(
        public bool $inventoryAvailable,
        public array $contaoExtensions,
        public array $dependencies,
        public array $abandoned,
        public ?string $contaoCoreVersion,
        public ?AuditReport $audit,
        public ?\DateTimeImmutable $auditRanAt,
        public IntegrityReport $integrity,
        public string $tab,
    ) {
    }

    public function auditStatus(): string
    {
        if (null === $this->audit) {
            return 'never';
        }

        return match ($this->audit->status) {
            AuditReport::COMPLETED => $this->audit->hasVulnerabilities() ? 'vulnerable' : 'clean',
            default => $this->audit->status,
        };
    }

    /**
     * @return list<Advisory>
     */
    public function advisories(): array
    {
        return $this->audit?->advisories ?? [];
    }

    public function packageCount(): int
    {
        return \count($this->contaoExtensions) + \count($this->dependencies);
    }
}
