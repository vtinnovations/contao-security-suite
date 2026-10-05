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

namespace Vtinnovations\ContaoSecuritySuite\Remediation\Handler;

use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationHandler;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationText;

/**
 * Shared plumbing for the handlers: translated copy through {@see RemediationText}.
 * No user-visible sentence is hard-coded in a handler.
 */
abstract class AbstractRemediationHandler implements RemediationHandler
{
    private ?RemediationText $text = null;

    protected function useText(?RemediationText $text): void
    {
        $this->text = $text;
    }

    /**
     * @param list<scalar|null> $params
     */
    protected function t(string $key, array $params = []): string
    {
        return ($this->text ??= new RemediationText())->t($key, $params);
    }
}
