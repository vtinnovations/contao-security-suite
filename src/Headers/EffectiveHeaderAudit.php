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
 * Runs the live-response header probe for every website root exactly once per
 * request and caches each result in tl_secsuite_snapshot. Shared by the header
 * checks so a scan fetches each site's response a single time, and re-used
 * (from the cache) by the module screen.
 */
final class EffectiveHeaderAudit
{
    /** @var array<int, ObservedHeaders>|null */
    private ?array $results = null;

    public function __construct(
        private readonly SiteRootProvider $roots,
        private readonly EffectiveHeaderProbe $probe,
        private readonly SnapshotRepository $snapshots,
        private readonly HeaderConfigRepository $configs,
        private readonly HstsState $hsts,
    ) {
    }

    /**
     * @return array<int, ObservedHeaders> keyed by root page id
     */
    public function results(): array
    {
        if (null !== $this->results) {
            return $this->results;
        }

        $this->results = [];

        foreach ($this->roots->roots() as $root) {
            $observed = $this->probe->probe($root);
            $this->results[$root->id] = $observed;

            $this->snapshots->store(
                HeaderOverview::SNAPSHOT_KIND,
                (string) $root->id,
                $observed->available ? 'observed' : 'unavailable',
                $observed->available
                    ? \sprintf('HTTP %s from %s', $observed->statusCode ?? '?', $observed->finalUrl ?? $observed->url)
                    : (string) $observed->error,
                $observed->toArray(),
            );
        }

        return $this->results;
    }

    /**
     * The headers the Suite / Contao intends to send for a root.
     *
     * @return array<string, string>
     */
    public function intendedHeaders(SiteRoot $root): array
    {
        $intended = $this->configs->forPage($root->id)->policy->compile();

        if ($this->hsts->isEnabled()) {
            $intended['Strict-Transport-Security'] = '(managed by Contao)';
        }

        if ($root->enableCsp && '' !== trim($root->csp)) {
            $intended['Content-Security-Policy'] = '(managed by the CSP module)';
        }

        return $intended;
    }

    /**
     * @return list<SiteRoot>
     */
    public function roots(): array
    {
        return $this->roots->roots();
    }
}
