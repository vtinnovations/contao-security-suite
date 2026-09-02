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
use Vtinnovations\ContaoSecuritySuite\Csp\SiteRootProvider;
use Vtinnovations\ContaoSecuritySuite\Persistence\SnapshotRepository;
use Vtinnovations\ContaoSecuritySuite\Site\HstsState;

/**
 * Composes the HTTP Headers screen view model for one website root. Read-only
 * and cheap: the "Configured" column is derived from local state, and the
 * "Observed" column comes from the cached result of the last audit scan — this
 * class never makes an HTTP request.
 */
final class HeaderOverview
{
    public const SNAPSHOT_KIND = 'headers.effective';

    public function __construct(
        private readonly SiteRootProvider $roots,
        private readonly HeaderConfigRepository $configs,
        private readonly HeaderPresetRegistry $presets,
        private readonly HeaderConflictAnalyzer $conflicts,
        private readonly SnapshotRepository $snapshots,
        private readonly HstsState $hsts,
    ) {
    }

    public function build(?int $selectedId): HeaderScreenView
    {
        $roots = $this->roots->roots();
        $selected = $this->resolveSelected($roots, $selectedId);
        $managedRootCount = \count($this->configs->allManaged());
        $presetInfo = array_map(
            fn (string $id): array => ['id' => $id, 'changes' => $this->presets->changes($id)],
            $this->presets->ids(),
        );

        if (null === $selected) {
            return new HeaderScreenView(
                roots: $roots,
                selectedRoot: null,
                config: HeaderConfigRecord::empty(0),
                rows: [],
                conflicts: [],
                compiledHeaders: [],
                presets: $presetInfo,
                permissionsFeatures: HeaderCatalog::PERMISSIONS_POLICY_FEATURES,
                observed: ObservedHeaders::unavailable('', 'No website root selected.'),
                hstsEnabled: $this->hsts->isEnabled(),
                cspEnabledForRoot: false,
                managedRootCount: $managedRootCount,
                lastAuditAt: null,
            );
        }

        $config = $this->configs->forPage($selected->id);
        $compiled = $config->policy->compile();
        $intended = $this->intendedHeaders($selected, $compiled);

        $snapshot = $this->snapshots->latest(self::SNAPSHOT_KIND, (string) $selected->id);
        $observed = null !== $snapshot ? ObservedHeaders::fromArray($snapshot->payload) : ObservedHeaders::unavailable('', 'No audit scan has fetched this root\'s live response yet.');

        return new HeaderScreenView(
            roots: $roots,
            selectedRoot: $selected,
            config: $config,
            rows: $this->rows($intended, $observed),
            conflicts: $this->conflicts->analyze($intended, $observed),
            compiledHeaders: $compiled,
            presets: $presetInfo,
            permissionsFeatures: HeaderCatalog::PERMISSIONS_POLICY_FEATURES,
            observed: $observed,
            hstsEnabled: $this->hsts->isEnabled(),
            cspEnabledForRoot: $selected->enableCsp,
            managedRootCount: $managedRootCount,
            lastAuditAt: $snapshot?->capturedAt,
        );
    }

    /**
     * The headers the Security Suite / Contao intends to send for this root:
     * the application-level policy, plus HSTS (Contao) and CSP (the CSP module)
     * where those are active.
     *
     * @param array<string, string> $compiled
     *
     * @return array<string, string>
     */
    public function intendedHeaders(SiteRoot $root, array $compiled): array
    {
        $intended = $compiled;

        if ($this->hsts->isEnabled()) {
            $intended['Strict-Transport-Security'] = '(managed by Contao)';
        }

        if ($root->enableCsp && '' !== trim($root->csp)) {
            $intended['Content-Security-Policy'] = '(managed by the CSP module)';
        }

        return $intended;
    }

    /**
     * @param array<string, string> $intended
     *
     * @return list<HeaderRow>
     */
    private function rows(array $intended, ObservedHeaders $observed): array
    {
        $rows = [];

        foreach (HeaderCatalog::names() as $name) {
            $classification = HeaderCatalog::classify($name);
            $configuredValue = $intended[$name] ?? null;
            $observedValue = $observed->first($name);
            $observedCount = $observed->count($name);

            $status = match (true) {
                null !== $configuredValue && null !== $observedValue => HeaderRow::OK,
                null !== $configuredValue => $observed->available ? HeaderRow::NOT_OBSERVED : HeaderRow::NOT_OBSERVED,
                null !== $observedValue => HeaderRow::EXTERNAL,
                HeaderCatalog::RECOMMENDED === $classification => HeaderRow::MISSING,
                default => HeaderRow::INACTIVE,
            };

            $rows[] = new HeaderRow(
                name: $name,
                classification: $classification,
                configuredValue: $configuredValue,
                observedValue: $observedValue,
                observedCount: $observedCount,
                status: $status,
                liveAuditAvailable: $observed->available,
            );
        }

        return $rows;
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
}
