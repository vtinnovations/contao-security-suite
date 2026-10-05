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
use Vtinnovations\ContaoSecuritySuite\Site\TlsHealthService;

/** Honest HTTPS/certificate health, intentionally narrower than a TLS scanner. */
final class TlsHealthCheck implements SecurityCheck
{
    public function __construct(private readonly TlsHealthService $health)
    {
    }

    public function key(): string { return 'ssl_tls.certificate_health'; }
    public function category(): string { return CheckCategory::SSL_TLS; }

    public function run(): CheckResult
    {
        $results = $this->health->results();
        if ([] === $results) {
            return CheckResult::info($this->key(), $this->category(), 'HTTPS and certificate health', 'No configured website hostname could be checked from this environment.');
        }

        $evidence = [];
        $problems = [];
        $now = time();
        foreach ($results as $result) {
            if (!$result->available) {
                $problems[] = $result->host.': '.$result->error;
                continue;
            }
            if (!$result->hostnameMatches) $problems[] = $result->host.': certificate hostname mismatch';
            if (null !== $result->expiresAt && $result->expiresAt <= $now) $problems[] = $result->host.': certificate expired';
            elseif (null !== $result->expiresAt && $result->expiresAt <= $now + 30 * 86400) $problems[] = $result->host.': certificate expires soon ('.date('Y-m-d', $result->expiresAt).')';
            $evidence[] = $result->host.': HTTPS reachable'.(null !== $result->expiresAt ? ', expires '.date('Y-m-d', $result->expiresAt) : '');
        }

        if ([] !== $problems) {
            $severity = (bool) array_filter($problems, static fn (string $p): bool => str_contains($p, 'expired') || str_contains($p, 'mismatch')) ? Severity::High : Severity::Medium;
            return CheckResult::warning($this->key(), $this->category(), 10, $severity, 'HTTPS/certificate health needs review', 'The bounded HTTPS probe found a connectivity, certificate-expiry or hostname problem. Certificate replacement remains a web-server or hosting action.', array_merge($evidence, $problems), 'TLS certificate', RemediationType::Guided);
        }

        return CheckResult::passed($this->key(), $this->category(), 10, 'HTTPS and certificates look healthy', 'Configured website hostnames accepted an HTTPS connection and their certificates were valid for the checked host at scan time.', $evidence);
    }
}
