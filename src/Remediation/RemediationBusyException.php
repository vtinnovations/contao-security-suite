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
 * A bulk remediation was refused because another one is already running (#33).
 */
final class RemediationBusyException extends \RuntimeException
{
    public function __construct()
    {
        parent::__construct('A bulk remediation is already running. Wait for it to finish and try again.');
    }
}
