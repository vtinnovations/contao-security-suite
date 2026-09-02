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

namespace Vtinnovations\ContaoSecuritySuite\Files;

/**
 * A sensitive-file remediation (move / delete / restore) could not be completed
 * safely. The message is administrator-facing and never contains an absolute
 * server path.
 */
final class FileRemediationException extends \RuntimeException
{
}
