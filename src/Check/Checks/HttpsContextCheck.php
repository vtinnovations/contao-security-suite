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

namespace Vtinnovations\ContaoSecuritySuite\Check\Checks;

use Symfony\Component\HttpFoundation\RequestStack;
use Vtinnovations\ContaoSecuritySuite\Check\CheckCategory;
use Vtinnovations\ContaoSecuritySuite\Check\CheckResult;
use Vtinnovations\ContaoSecuritySuite\Check\SecurityCheck;
use Vtinnovations\ContaoSecuritySuite\Enum\RemediationType;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Site\RootPageInspector;

/**
 * HTTPS posture from two local signals only:
 *
 *  1. the scheme of the current backend request;
 *  2. the "useSSL" flag on each configured website root.
 *
 * Scope: this does not open a connection to any site, does not verify the TLS
 * certificate and does not check redirect behaviour — that needs the HTTP
 * response scanner planned for a later stage. The summary says so.
 */
final class HttpsContextCheck implements SecurityCheck
{
    private const WEIGHT = 15;

    public function __construct(
        private readonly RequestStack $requestStack,
        private readonly RootPageInspector $roots,
    ) {
    }

    public function key(): string
    {
        return 'headers.https_context';
    }

    public function category(): string
    {
        return CheckCategory::HTTP_HEADERS;
    }

    public function run(): CheckResult
    {
        $request = $this->requestStack->getMainRequest();
        $backendSecure = null !== $request ? $request->isSecure() : null;

        $roots = $this->roots->roots();
        $httpRoots = array_values(array_filter($roots, static fn ($r): bool => !$r->useSsl));

        $evidence = [];
        $evidence[] = null !== $backendSecure
            ? 'Current backend request scheme: '.($backendSecure ? 'https' : 'http')
            : 'Current backend request scheme: not determinable (running outside a request)';
        $evidence[] = \sprintf('%d website root(s) configured; %d set to serve http:// URLs (useSSL off)', \count($roots), \count($httpRoots));

        foreach ($httpRoots as $root) {
            $evidence[] = 'http:// root: '.$root->label();
        }

        $scopeNote = ' This reflects the request scheme and the per-root useSSL flag only; it does not verify the live TLS certificate or HTTP→HTTPS redirects.';

        if (false === $backendSecure) {
            return CheckResult::failed(
                $this->key(),
                CheckCategory::HTTP_HEADERS,
                self::WEIGHT,
                Severity::High,
                'The backend is being accessed over plain HTTP',
                'This backend request is not encrypted, so the session cookie and credentials travel in clear text. Serve the backend over HTTPS only.'.$scopeNote,
                $evidence,
                'Backend request',
                RemediationType::Manual,
            );
        }

        if ([] !== $httpRoots) {
            return CheckResult::warning(
                $this->key(),
                CheckCategory::HTTP_HEADERS,
                self::WEIGHT,
                Severity::Medium,
                \sprintf('%d website root(s) are configured for http:// URLs', \count($httpRoots)),
                'One or more website roots have "useSSL" disabled, so Contao generates http:// URLs for them.'.$scopeNote,
                $evidence,
                'tl_page (useSSL)',
            );
        }

        if (null === $backendSecure && [] === $roots) {
            return CheckResult::info(
                $this->key(),
                CheckCategory::HTTP_HEADERS,
                'HTTPS context',
                'No website roots are configured and the check ran outside a request, so HTTPS posture cannot be assessed yet.'.$scopeNote,
                $evidence,
            );
        }

        return CheckResult::passed(
            $this->key(),
            CheckCategory::HTTP_HEADERS,
            self::WEIGHT,
            'HTTPS is in use',
            'The backend request is encrypted and every configured website root has "useSSL" enabled.'.$scopeNote,
            $evidence,
        );
    }
}
