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

namespace Vtinnovations\ContaoSecuritySuite\Enum;

/**
 * How the Security Suite can act on a finding. Every implemented security check
 * is classified into exactly one of these — the single source is
 * {@see \Vtinnovations\ContaoSecuritySuite\Remediation\RemediationCatalog}.
 *
 *  - AutoSafe    the Suite can fix it itself with no compatibility risk;
 *  - AutoConfirm the Suite can fix it, but the change has consequences and needs
 *                an explicit confirmation with a preview;
 *  - Assisted    the Suite cannot finish the fix, but it can take the
 *                administrator straight to the right Contao screen / give exact
 *                steps (the finding then resolves on the next scan);
 *  - Manual      the fix is outside the application (hosting / server / a
 *                developer decision) — instructions only;
 *  - None        informational finding, no remediation is appropriate.
 */
enum RemediationClass: string
{
    case AutoSafe = 'auto_safe';
    case AutoConfirm = 'auto_confirm';
    case Assisted = 'assisted';
    case Manual = 'manual';
    case None = 'none';

    /** The Suite can apply this itself (with or without a confirmation step). */
    public function isAutomatic(): bool
    {
        return self::AutoSafe === $this || self::AutoConfirm === $this;
    }

    /** A preview + explicit confirmation must be shown before applying. */
    public function requiresConfirmation(): bool
    {
        return self::AutoConfirm === $this;
    }

    /** Included by default in a "fix everything safe" run. */
    public function safeByDefault(): bool
    {
        return self::AutoSafe === $this;
    }

    public function labelKey(): string
    {
        return match ($this) {
            self::AutoSafe => 'autoSafe',
            self::AutoConfirm => 'autoConfirm',
            self::Assisted => 'assisted',
            self::Manual => 'manual',
            self::None => 'none',
        };
    }

    public function token(): string
    {
        return match ($this) {
            self::AutoSafe => 'positive',
            self::AutoConfirm => 'warning',
            self::Assisted => 'info',
            self::Manual, self::None => 'neutral',
        };
    }

    public function icon(): string
    {
        return match ($this) {
            self::AutoSafe => 'severity-success',
            self::AutoConfirm => 'severity-warning',
            self::Assisted => 'arrow-right',
            self::Manual => 'discipline-audit',
            self::None => 'severity-info',
        };
    }
}
