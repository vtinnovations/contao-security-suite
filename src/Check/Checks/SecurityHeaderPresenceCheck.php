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

/**
 * Audits the recommended security response headers (X-Content-Type-Options,
 * Referrer-Policy, Permissions-Policy) against each website root's live
 * response.
 *
 *  - The live response is fetched only during this scan, and safely: any
 *    unreachable / dev / offline host is treated as "not observed", never as a
 *    failure.
 *  - A recommended header that is neither configured nor observed is a finding.
 *  - When no root's response could be fetched at all, the result is
 *    informational — never "passed" on the strength of a failed request.
 */
final class SecurityHeaderPresenceCheck implements SecurityCheck
{
    private const WEIGHT = 12;

    /** The headers this check treats as expected on every site. */
    private const EXPECTED = ['X-Content-Type-Options', 'Referrer-Policy', 'Permissions-Policy'];

    public function __construct(private readonly EffectiveHeaderAudit $audit)
    {
    }

    public function key(): string
    {
        return 'headers.security_headers';
    }

    public function category(): string
    {
        return CheckCategory::HTTP_HEADERS;
    }

    public function run(): CheckResult
    {
        $roots = $this->audit->roots();

        if ([] === $roots) {
            return CheckResult::info($this->key(), CheckCategory::HTTP_HEADERS, 'Security response headers',
                'No website roots are configured, so there is no live response to audit yet.');
        }

        $results = $this->audit->results();
        $evidence = [];
        $rootsWithGaps = [];
        $anyObserved = false;

        foreach ($roots as $root) {
            $observed = $results[$root->id] ?? null;
            $intended = $this->audit->intendedHeaders($root);

            if (null === $observed || !$observed->available) {
                $evidence[] = \sprintf('%s: live response not fetched (%s)', $root->label(), $observed?->error ?? 'unavailable');

                continue;
            }

            $anyObserved = true;
            $missing = [];

            foreach (self::EXPECTED as $header) {
                if (!isset($intended[$header]) && !$observed->has($header)) {
                    $missing[] = $header;
                }
            }

            // Weak Referrer-Policy is worth calling out even when present.
            $referrer = strtolower((string) $observed->first('Referrer-Policy'));
            if ('' !== $referrer && \in_array($referrer, ['unsafe-url', 'no-referrer-when-downgrade', ''], true)) {
                $missing[] = 'Referrer-Policy (weak value "'.$referrer.'")';
            }

            if ([] !== $missing) {
                $rootsWithGaps[$root->label()] = $missing;
                $evidence[] = \sprintf('%s: missing %s', $root->label(), implode(', ', $missing));
            } else {
                $evidence[] = \sprintf('%s: all recommended headers present', $root->label());
            }
        }

        if (!$anyObserved) {
            return CheckResult::info($this->key(), CheckCategory::HTTP_HEADERS, 'Security response headers',
                'The live frontend response of every website root was unreachable from this environment, so header presence could not be verified. This is expected on local / offline installations; re-run the audit from the production server.',
                $evidence);
        }

        if ([] !== $rootsWithGaps) {
            $count = \count($rootsWithGaps);

            return CheckResult::warning(
                $this->key(),
                CheckCategory::HTTP_HEADERS,
                self::WEIGHT,
                Severity::Medium,
                \sprintf('%d website root(s) are missing recommended security headers', $count),
                'One or more website roots do not send every recommended security header. Configure them on the HTTP Headers screen (applied at the application level, without touching .htaccess), or set them on your web server.',
                $evidence,
                'HTTP response headers',
                RemediationType::Guided,
            );
        }

        return CheckResult::passed(
            $this->key(),
            CheckCategory::HTTP_HEADERS,
            self::WEIGHT,
            'Recommended security headers are present',
            'Every reachable website root sends X-Content-Type-Options, Referrer-Policy and Permissions-Policy (or has them managed by the Security Suite).',
            $evidence,
        );
    }
}
