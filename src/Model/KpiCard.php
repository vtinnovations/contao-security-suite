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

namespace Vtinnovations\ContaoSecuritySuite\Model;

use Vtinnovations\ContaoSecuritySuite\Enum\SecurityDiscipline;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;

/**
 * A compact dashboard KPI card with a consistent component contract.
 *
 * `monitored = false` means the Security Suite does not yet collect this metric;
 * the card then shows "Not monitored yet" instead of a fabricated number.
 */
final readonly class KpiCard
{
    public function __construct(
        public string $id,
        public string $labelKey,
        public int|string $value,
        public Severity $severity,
        public SecurityDiscipline $discipline,
        public ?int $delta = null,
        public ?string $captionKey = null,
        public ?string $targetModule = null,
        public bool $monitored = true,
    ) {
    }

    public static function notMonitored(string $id, string $labelKey, SecurityDiscipline $discipline, ?string $targetModule = null): self
    {
        return new self($id, $labelKey, '—', Severity::Info, $discipline, null, 'notMonitored', $targetModule, false);
    }
}
