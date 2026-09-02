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

use Psr\Log\LoggerInterface;
use Vtinnovations\ContaoSecuritySuite\Check\CheckRegistry;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRecord;

/**
 * Re-runs the single check behind a finding straight after a fix has been
 * applied (#4: PREVIEW → APPLY → VERIFY). A fix is only considered successful
 * when the check no longer produces a finding of the same severity or worse.
 *
 * This is deliberately targeted — one cheap config check — so a trivial safe
 * fix does not trigger a full filesystem / Composer / remote-header scan (#34).
 * The coordinator still runs a normal scan afterwards to refresh the score.
 */
final class RemediationVerifier
{
    public function __construct(
        private readonly CheckRegistry $registry,
        private readonly ?LoggerInterface $logger = null,
    ) {
    }

    /**
     * @return array{verified: bool, reason: ?string}
     */
    public function verify(FindingRecord $finding): array
    {
        $check = $this->registry->byKey($finding->checkKey);

        if (null === $check) {
            // No check to re-run (e.g. the check was removed) — leave the
            // resolution to the coordinator's full re-scan.
            return ['verified' => false, 'reason' => 'no check to re-run for '.$finding->checkKey];
        }

        try {
            $result = $check->run();
        } catch (\Throwable $e) {
            $this->logger?->warning('Security Suite could not verify a remediation.', [
                'check' => $finding->checkKey,
                'message' => $e->getMessage(),
            ]);

            return ['verified' => false, 'reason' => 'the verification check could not run'];
        }

        if (!$result->producesFinding()) {
            return ['verified' => true, 'reason' => null];
        }

        if ($result->severity->rank() < $finding->severity->rank()) {
            // The condition is materially improved (lower severity) — treat it
            // as fixed for the original finding; the reduced condition will be
            // re-detected by the coordinator's scan as its own lower finding.
            return ['verified' => true, 'reason' => null];
        }

        return ['verified' => false, 'reason' => 'the condition is still present after applying the fix'];
    }
}
