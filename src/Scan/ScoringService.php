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

namespace Vtinnovations\ContaoSecuritySuite\Scan;

use Vtinnovations\ContaoSecuritySuite\Check\CheckCategory;
use Vtinnovations\ContaoSecuritySuite\Check\CheckResult;

/**
 * The security score model. Deterministic and centralised:
 *
 *  - every check declares an integer weight;
 *  - a passed check earns its full weight, a warning earns half, a failure
 *    earns none;
 *  - informational and errored checks are excluded entirely (they carry no
 *    verdict, so scoring them would invent one);
 *  - score = round(100 * earned / possible), null when nothing was scorable.
 *
 * The same formula runs per security domain for the breakdown. Because each
 * persisted finding also stores its check's weight, the UI can later explain
 * exactly how many points a given issue costs.
 */
final class ScoringService
{
    /**
     * @param list<CheckResult> $results
     * @param int               $implementedCheckCount total registered checks (for the "based on N checks" label)
     */
    public function score(array $results, int $implementedCheckCount): ScoreBreakdown
    {
        $possible = 0;
        $earned = 0.0;
        $scored = 0;

        /** @var array<string, array{possible: int, earned: float, monitored: bool}> $domains */
        $domains = [];

        foreach (CheckCategory::ids() as $id) {
            $domains[$id] = ['possible' => 0, 'earned' => 0.0, 'monitored' => false];
        }

        foreach ($results as $result) {
            $domain = CheckCategory::exists($result->category) ? $result->category : null;

            if (null !== $domain) {
                $domains[$domain]['monitored'] = true;
            }

            if (!$result->outcome->countsTowardScore()) {
                continue;
            }

            $weight = max(0, $result->weight);
            $gain = $weight * $result->outcome->scoreFraction();

            $possible += $weight;
            $earned += $gain;
            ++$scored;

            if (null !== $domain) {
                $domains[$domain]['possible'] += $weight;
                $domains[$domain]['earned'] += $gain;
            }
        }

        $categoryScores = [];
        $categoryMonitored = [];

        foreach ($domains as $id => $data) {
            $categoryMonitored[$id] = $data['monitored'];
            $categoryScores[$id] = $data['possible'] > 0
                ? (int) round(100 * $data['earned'] / $data['possible'])
                : null;
        }

        return new ScoreBreakdown(
            total: $possible > 0 ? (int) round(100 * $earned / $possible) : null,
            possibleWeight: $possible,
            scoredCheckCount: $scored,
            implementedCheckCount: $implementedCheckCount,
            categoryScores: $categoryScores,
            categoryMonitored: $categoryMonitored,
        );
    }
}
