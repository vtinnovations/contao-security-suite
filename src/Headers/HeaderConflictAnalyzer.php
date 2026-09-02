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

use Vtinnovations\ContaoSecuritySuite\Enum\Severity;

/**
 * Compares what the Security Suite / Contao is configured to send with the
 * headers actually seen on the live response, and reports duplicates,
 * contradictions and insecure combinations.
 */
final class HeaderConflictAnalyzer
{
    /**
     * @param array<string, string> $configured canonical header name => value the Suite/Contao intends to send
     *
     * @return list<HeaderConflict>
     */
    public function analyze(array $configured, ObservedHeaders $observed): array
    {
        if (!$observed->available) {
            return [];
        }

        $conflicts = [];

        // Duplicate single-value headers.
        foreach (['Content-Security-Policy', 'Strict-Transport-Security', 'Referrer-Policy', 'X-Frame-Options', 'Cross-Origin-Opener-Policy'] as $header) {
            if ($observed->count($header) > 1) {
                $conflicts[] = new HeaderConflict(
                    'duplicate',
                    'Content-Security-Policy' === $header || 'Strict-Transport-Security' === $header ? Severity::Medium : Severity::Low,
                    $header,
                    \sprintf('The response carries %d %s headers. Browsers combine multiple %s headers restrictively (CSP) or use only the first (others) — send exactly one.', $observed->count($header), $header, $header),
                );
            }
        }

        // Contradictory X-Frame-Options between config and observed.
        $configuredXfo = $this->normalise($configured['X-Frame-Options'] ?? null);
        $observedXfo = $this->normalise($observed->first('X-Frame-Options'));
        if (null !== $configuredXfo && null !== $observedXfo && $configuredXfo !== $observedXfo) {
            $conflicts[] = new HeaderConflict('mismatch', Severity::Low, 'X-Frame-Options',
                \sprintf('Configured as "%s" but the live response sends "%s" — another layer (web server, proxy or extension) is overriding it.', $configuredXfo, $observedXfo));
        }

        // Server vs Suite value mismatch for the headers we manage.
        foreach ($configured as $name => $value) {
            $canonical = HeaderCatalog::canonical($name);
            if (\in_array($canonical, ['X-Frame-Options'], true)) {
                continue; // handled above
            }
            $seen = $observed->first($canonical);
            if (null !== $seen && $this->normalise($seen) !== $this->normalise($value)) {
                $conflicts[] = new HeaderConflict('mismatch', Severity::Low, $canonical,
                    \sprintf('The Security Suite is configured to send "%s: %s", but the live response sends "%s". Something outside Contao is setting this header.', $canonical, $value, $seen));
            }
        }

        // CORS wildcard + credentials.
        $acao = $observed->first('Access-Control-Allow-Origin');
        $acac = $observed->first('Access-Control-Allow-Credentials');
        if ('*' === $this->normalise($acao) && 'true' === strtolower((string) $acac)) {
            $conflicts[] = new HeaderConflict('cors_wildcard_credentials', Severity::High, 'Access-Control-Allow-Origin',
                'Access-Control-Allow-Origin: * together with Access-Control-Allow-Credentials: true exposes credentialed responses to every origin. Browsers reject this combination, but it signals a misconfigured CORS layer.');
        } elseif ('*' === $this->normalise($acao)) {
            $conflicts[] = new HeaderConflict('cors_wildcard', Severity::Low, 'Access-Control-Allow-Origin',
                'Access-Control-Allow-Origin: * allows any site to read responses from this origin. Restrict it to the origins that genuinely need cross-origin access.');
        }

        // Legacy X-XSS-Protection with a filtering value.
        $xss = $this->normalise($observed->first('X-XSS-Protection'));
        if (null !== $xss && '0' !== $xss) {
            $conflicts[] = new HeaderConflict('legacy_xss_protection', Severity::Low, 'X-XSS-Protection',
                \sprintf('X-XSS-Protection: %s is sent. The legacy XSS auditor it enables is removed from modern browsers and has caused vulnerabilities of its own; "0" or omitting the header is the current guidance. Rely on Content-Security-Policy instead.', $xss));
        }

        return $conflicts;
    }

    private function normalise(?string $value): ?string
    {
        if (null === $value) {
            return null;
        }

        $value = trim(preg_replace('/\s+/', ' ', $value) ?? '');

        return '' === $value ? null : strtolower($value);
    }
}
