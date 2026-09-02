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

namespace Vtinnovations\ContaoSecuritySuite\Reports;

use Vtinnovations\ContaoSecuritySuite\Check\CheckCategory;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRecord;

/**
 * Maps Security Suite domains to the external control frameworks they are
 * commonly cited under. This is deliberately worded as "security evidence
 * relevant to ..." — the Security Suite never asserts that an installation is
 * "GDPR compliant", "ISO 27001 compliant" or "OWASP compliant".
 */
final class ComplianceMapper
{
    /**
     * category => list of [framework, reference].
     *
     * @var array<string, list<array{0: string, 1: string}>>
     */
    private const MAP = [
        CheckCategory::HTTP_HEADERS => [
            ['OWASP', 'ASVS v4 §14.4 — HTTP security headers'],
            ['ISO 27001', 'A.8.20 — Network security'],
        ],
        CheckCategory::CSP => [
            ['OWASP', 'ASVS v4 §14.4.3 — Content Security Policy'],
        ],
        CheckCategory::AUTHENTICATION => [
            ['OWASP', 'ASVS v4 §2 — Authentication'],
            ['GDPR', 'Art. 32(1)(b) — confidentiality of processing'],
            ['ISO 27001', 'A.5.17 — Authentication information'],
        ],
        CheckCategory::USER_SECURITY => [
            ['OWASP', 'ASVS v4 §1.2 / §4 — Access control'],
            ['GDPR', 'Art. 32(1)(b) / Art. 25 — access limitation'],
            ['ISO 27001', 'A.5.15 — Access control; A.5.18 — Access rights'],
        ],
        CheckCategory::FILE_SECURITY => [
            ['OWASP', 'ASVS v4 §12 — Files and resources'],
            ['ISO 27001', 'A.8.9 — Configuration management; A.8.7 — Protection against malware'],
        ],
        CheckCategory::EXTENSIONS => [
            ['OWASP', 'Top 10 A06:2021 — Vulnerable and outdated components'],
            ['ISO 27001', 'A.8.8 — Management of technical vulnerabilities'],
        ],
        CheckCategory::SERVER_CONFIGURATION => [
            ['OWASP', 'Top 10 A05:2021 — Security misconfiguration'],
            ['ISO 27001', 'A.8.9 — Configuration management'],
        ],
        CheckCategory::CONTAO_CORE => [
            ['OWASP', 'Top 10 A06:2021 — Vulnerable and outdated components'],
            ['ISO 27001', 'A.8.8 — Management of technical vulnerabilities'],
        ],
        CheckCategory::SSL_TLS => [
            ['OWASP', 'ASVS v4 §9 — Communications'],
            ['GDPR', 'Art. 32(1)(a) — encryption'],
        ],
        CheckCategory::MONITORING => [
            ['OWASP', 'ASVS v4 §7 — Error handling and logging'],
            ['GDPR', 'Art. 33 — breach detection and notification readiness'],
            ['ISO 27001', 'A.8.15 — Logging; A.8.16 — Monitoring activities'],
        ],
    ];

    /**
     * @param list<FindingRecord> $findings
     *
     * @return list<array{framework: string, reference: string, evidence: string}>
     */
    public function forFindings(array $findings): array
    {
        $categories = [];
        foreach ($findings as $finding) {
            $categories[$finding->category] = ($categories[$finding->category] ?? 0) + 1;
        }

        $out = [];

        foreach (self::MAP as $category => $references) {
            $open = $categories[$category] ?? 0;

            foreach ($references as [$framework, $reference]) {
                $out[] = [
                    'framework' => $framework,
                    'reference' => $reference,
                    'evidence' => 0 === $open
                        ? 'No open findings in this domain in this report.'
                        : \sprintf('%d open finding(s) in this domain — see the findings section.', $open),
                ];
            }
        }

        return $out;
    }
}
