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

namespace Vtinnovations\ContaoSecuritySuite\Check\Checks;

use Vtinnovations\ContaoSecuritySuite\Check\CheckCategory;
use Vtinnovations\ContaoSecuritySuite\Check\CheckResult;
use Vtinnovations\ContaoSecuritySuite\Check\SecurityCheck;
use Vtinnovations\ContaoSecuritySuite\Enum\RemediationType;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Headers\EffectiveHeaderAudit;
use Vtinnovations\ContaoSecuritySuite\Headers\HeaderConflictAnalyzer;

/**
 * Detects duplicate and contradictory security headers on the live response —
 * a second Content-Security-Policy or HSTS header, an X-Frame-Options value the
 * server overrides, a permissive CORS combination, a legacy X-XSS-Protection
 * filter — anything that means the effective header differs from what Contao is
 * configured to send. These usually come from Apache/nginx/Plesk, a proxy, a CDN
 * or another extension.
 */
final class HeaderConflictCheck implements SecurityCheck
{
    private const WEIGHT = 8;

    public function __construct(
        private readonly EffectiveHeaderAudit $audit,
        private readonly HeaderConflictAnalyzer $analyzer,
    ) {
    }

    public function key(): string
    {
        return 'headers.conflicts';
    }

    public function category(): string
    {
        return CheckCategory::HTTP_HEADERS;
    }

    public function run(): CheckResult
    {
        $roots = $this->audit->roots();

        if ([] === $roots) {
            return CheckResult::info($this->key(), CheckCategory::HTTP_HEADERS, 'Security header conflicts', 'No website roots are configured.');
        }

        $results = $this->audit->results();
        $evidence = [];
        $highest = Severity::Low;
        $conflictCount = 0;
        $anyObserved = false;

        foreach ($roots as $root) {
            $observed = $results[$root->id] ?? null;

            if (null === $observed || !$observed->available) {
                continue;
            }

            $anyObserved = true;
            $conflicts = $this->analyzer->analyze($this->audit->intendedHeaders($root), $observed);

            foreach ($conflicts as $conflict) {
                ++$conflictCount;
                $evidence[] = \sprintf('%s — %s: %s', $root->label(), $conflict->headerName, $conflict->detail);

                if ($conflict->severity->rank() > $highest->rank()) {
                    $highest = $conflict->severity;
                }
            }
        }

        if (!$anyObserved) {
            return CheckResult::info($this->key(), CheckCategory::HTTP_HEADERS, 'Security header conflicts',
                'No website root response could be fetched from this environment, so header conflicts could not be checked.');
        }

        if ($conflictCount > 0) {
            return CheckResult::warning(
                $this->key(),
                CheckCategory::HTTP_HEADERS,
                self::WEIGHT,
                $highest,
                \sprintf('%d security header conflict(s) detected on the live response', $conflictCount),
                'The effective HTTP response contains duplicate, contradictory or insecure security headers. Resolve them so the Contao-native configuration is the single source, and verify with your browser\'s network tab.',
                $evidence,
                'HTTP response headers',
                RemediationType::Manual,
            );
        }

        return CheckResult::passed(
            $this->key(),
            CheckCategory::HTTP_HEADERS,
            self::WEIGHT,
            'No security header conflicts detected',
            'The live response headers match what Contao is configured to send, with no duplicates or contradictions.',
            $evidence,
        );
    }
}
