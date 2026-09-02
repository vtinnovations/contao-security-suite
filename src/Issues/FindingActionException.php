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

namespace Vtinnovations\ContaoSecuritySuite\Issues;

/**
 * A finding state-change was rejected because the request was invalid (unknown
 * finding, missing required reason, illegal transition). The controller turns
 * this into a backend error message, never a 500.
 */
final class FindingActionException extends \RuntimeException
{
    public static function notFound(int $id): self
    {
        return new self(\sprintf('Finding %d does not exist.', $id));
    }

    public static function reasonRequired(): self
    {
        return new self('A reason is required to accept the risk of a finding.');
    }

    public static function illegalTransition(string $from, string $to): self
    {
        return new self(\sprintf('A finding cannot move from "%s" to "%s".', $from, $to));
    }
}
