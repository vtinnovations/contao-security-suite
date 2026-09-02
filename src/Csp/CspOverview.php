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

namespace Vtinnovations\ContaoSecuritySuite\Csp;

use Vtinnovations\ContaoSecuritySuite\Persistence\CspBackupRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\CspConfigRepository;

/**
 * Composes the CSP screen view model for one selected website root. Read-only —
 * it never changes anything. The live "Generated policy" preview is compiled
 * from the currently saved editor state, so what the administrator sees is
 * exactly what {@see CspApplicator::apply()} would write.
 */
final class CspOverview
{
    public function __construct(
        private readonly SiteRootProvider $roots,
        private readonly CspConfigRepository $configs,
        private readonly CspBackupRepository $backups,
        private readonly CspPresetRegistry $presets,
        private readonly CspPolicyBuilder $builder,
    ) {
    }

    public function build(?int $selectedId): CspScreenView
    {
        $roots = $this->roots->roots();
        $selected = $this->resolveSelected($roots, $selectedId);

        if (null === $selected) {
            return new CspScreenView(
                roots: [],
                selectedRoot: null,
                config: \Vtinnovations\ContaoSecuritySuite\Persistence\CspConfigRecord::empty(0),
                build: $this->builder->build(new CspBuildRequest()),
                presetsByCategory: $this->presets->byCategory(),
                latestBackup: null,
                hasUnmanagedNativePolicy: false,
                managedRootCount: 0,
            );
        }

        $config = $this->configs->forPage($selected->id);
        $build = $this->builder->build($config->toBuildRequest());

        return new CspScreenView(
            roots: $roots,
            selectedRoot: $selected,
            config: $config,
            build: $build,
            presetsByCategory: $this->presets->byCategory(),
            latestBackup: $this->backups->latestFor($selected->id),
            hasUnmanagedNativePolicy: !$config->managed && $selected->hasSubstantivePolicy(),
            managedRootCount: $this->managedRootCount($roots),
        );
    }

    /**
     * @param list<SiteRoot> $roots
     */
    private function resolveSelected(array $roots, ?int $selectedId): ?SiteRoot
    {
        if (null !== $selectedId) {
            foreach ($roots as $root) {
                if ($root->id === $selectedId) {
                    return $root;
                }
            }
        }

        return $roots[0] ?? null;
    }

    /**
     * @param list<SiteRoot> $roots
     */
    private function managedRootCount(array $roots): int
    {
        $rootIds = array_map(static fn (SiteRoot $r): int => $r->id, $roots);
        $count = 0;

        foreach ($this->configs->allManaged() as $config) {
            if (\in_array($config->pageId, $rootIds, true)) {
                ++$count;
            }
        }

        return $count;
    }
}
