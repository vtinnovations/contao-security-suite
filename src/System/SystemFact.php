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

namespace Vtinnovations\ContaoSecuritySuite\System;

/**
 * One line in the System audit: a label, the observed value, and a status token
 * for how it should be presented.
 *
 * `status` is one of: ok, warning, danger, info, unknown. "unknown" is used
 * whenever a value genuinely could not be determined — it is never shown as
 * healthy in that case.
 */
final readonly class SystemFact
{
    public function __construct(
        public string $label,
        public string $value,
        public string $status = 'info',
        public ?string $note = null,
    ) {
    }

    public static function ok(string $label, string $value, ?string $note = null): self
    {
        return new self($label, $value, 'ok', $note);
    }

    public static function info(string $label, string $value, ?string $note = null): self
    {
        return new self($label, $value, 'info', $note);
    }

    public static function warning(string $label, string $value, ?string $note = null): self
    {
        return new self($label, $value, 'warning', $note);
    }

    public static function danger(string $label, string $value, ?string $note = null): self
    {
        return new self($label, $value, 'danger', $note);
    }

    public static function unknown(string $label, ?string $note = null): self
    {
        return new self($label, 'Not evaluated', 'unknown', $note);
    }

    public function token(): string
    {
        return match ($this->status) {
            'ok' => 'positive',
            'warning' => 'warning',
            'danger' => 'high',
            default => 'neutral',
        };
    }
}
