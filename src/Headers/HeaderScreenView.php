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

namespace Vtinnovations\ContaoSecuritySuite\Headers;

use Vtinnovations\ContaoSecuritySuite\Csp\SiteRoot;

/**
 * Everything the HTTP Headers screen renders for the currently selected website
 * root (or an "all roots" summary when none is selected).
 */
final readonly class HeaderScreenView
{
    /**
     * @param list<SiteRoot>       $roots
     * @param list<HeaderRow>      $rows
     * @param list<HeaderConflict> $conflicts
     * @param array<string, string> $compiledHeaders
     * @param list<array{id: string, changes: list<string>}> $presets
     * @param list<string>         $permissionsFeatures
     */
    public function __construct(
        public array $roots,
        public ?SiteRoot $selectedRoot,
        public HeaderConfigRecord $config,
        public array $rows,
        public array $conflicts,
        public array $compiledHeaders,
        public array $presets,
        public array $permissionsFeatures,
        public ObservedHeaders $observed,
        public bool $hstsEnabled,
        public bool $cspEnabledForRoot,
        public int $managedRootCount,
        public ?\DateTimeImmutable $lastAuditAt,
    ) {
    }

    public function hasRoots(): bool
    {
        return [] !== $this->roots;
    }

    public function isManaged(): bool
    {
        return $this->config->managed;
    }

    public function hasConflicts(): bool
    {
        return [] !== $this->conflicts;
    }

    public function liveAuditAvailable(): bool
    {
        return $this->observed->available;
    }

    public function recommendedMissingCount(): int
    {
        return \count(array_filter(
            $this->rows,
            static fn (HeaderRow $r): bool => HeaderCatalog::RECOMMENDED === $r->classification && HeaderRow::MISSING === $r->status,
        ));
    }
}
