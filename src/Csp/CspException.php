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

    /** Translation key under MSC.securitySuite.cspPage.message (the UI shows the translated text). */
    public string $key = '';

    /** @var list<int|string> */
    public array $params = [];

    public static function notARoot(int $pageId): self
    {
        $e = new self(\sprintf('Page %d is not a Contao website root.', $pageId));
        $e->key = 'errorNotRoot';

        return $e;
    }

    public static function unknownRoot(): self
    {
        $e = new self('No website root was selected.');
        $e->key = 'errorNoRoot';

        return $e;
    }

    /**
     * @param list<CspValidationIssue> $issues
     */
    public static function invalidPolicy(array $issues): self
    {
        $e = new self('The compiled Content Security Policy is not valid and was not applied.');
        $e->issues = $issues;
        $e->key = 'errorInvalidPolicy';

        return $e;
    }

    public static function noBackup(int $pageId): self
    {
        $e = new self(\sprintf('There is no previous CSP configuration recorded for website root %d.', $pageId));
        $e->key = 'errorNoBackup';
        $e->params = [$pageId];

        return $e;
    }

    public static function verificationFailed(int $pageId): self
    {
        $e = new self(\sprintf('The native CSP of website root %d did not match the generated policy after writing; nothing was changed.', $pageId));
        $e->key = 'errorVerification';
        $e->params = [$pageId];

        return $e;
    }
}
