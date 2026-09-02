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

namespace Vtinnovations\ContaoSecuritySuite\Csp;

/**
 * A CSP administrative action was rejected before anything was written: the
 * page is not a website root, the compiled policy is invalid, or there is no
 * backup to restore. The controller turns this into a backend error message —
 * `tl_page` is never left half-changed.
 */
final class CspException extends \RuntimeException
{
    /** @var list<CspValidationIssue> */
    public array $issues = [];

    public static function notARoot(int $pageId): self
    {
        return new self(\sprintf('Page %d is not a Contao website root.', $pageId));
    }

    public static function unknownRoot(): self
    {
        return new self('No website root was selected.');
    }

    /**
     * @param list<CspValidationIssue> $issues
     */
    public static function invalidPolicy(array $issues): self
    {
        $e = new self('The compiled Content Security Policy is not valid and was not applied.');
        $e->issues = $issues;

        return $e;
    }

    public static function noBackup(int $pageId): self
    {
        return new self(\sprintf('There is no previous CSP configuration recorded for website root %d.', $pageId));
    }
}
