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

/**
 * What a handler's {@see RemediationHandler::apply()} did: a safe human summary,
 * the changes made, whether a rollback is possible and the JSON-serialisable
 * snapshot of the previous Security-Suite-owned state (never secrets) that
 * {@see RemediationHandler::rollback()} would use.
 */
final readonly class RemediationApplication
{
    /**
     * @param list<string>         $changes
     * @param array<string, mixed> $snapshot
     */
    public function __construct(
        public string $summary,
        public array $changes,
        public bool $rollbackAvailable,
        public array $snapshot = [],
    ) {
    }

    public static function noop(string $summary): self
    {
        return new self($summary, [], false, []);
    }
}
