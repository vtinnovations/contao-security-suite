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

namespace Vtinnovations\ContaoSecuritySuite\Remediation;

use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRecord;

/**
 * Collects the tagged {@see GuidanceSource}s. A source that throws is skipped —
 * guidance is a convenience and must never break a screen or a bulk run.
 */
final class GuidanceRegistry
{
    /** @var list<GuidanceSource> */
    private array $sources;

    /**
     * @param iterable<GuidanceSource> $sources
     */
    public function __construct(iterable $sources = [])
    {
        $this->sources = array_values(iterator_to_array($sources, false));
    }

    public function forFinding(FindingRecord $finding): ?RemediationGuidance
    {
        foreach ($this->sources as $source) {
            if (!$source->supports($finding->checkKey)) {
                continue;
            }

            try {
                return $source->guide($finding);
            } catch (\Throwable) {
                return null;
            }
        }

        return null;
    }
}
