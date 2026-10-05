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

namespace Vtinnovations\ContaoSecuritySuite\Remediation\Guidance;

use Vtinnovations\ContaoSecuritySuite\Headers\EffectiveHeaderAudit;
use Vtinnovations\ContaoSecuritySuite\Headers\HeaderConflictAnalyzer;
use Vtinnovations\ContaoSecuritySuite\Headers\ObservedHeaders;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRecord;
use Vtinnovations\ContaoSecuritySuite\Remediation\GuidanceSource;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationGuidance;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationText;
use Vtinnovations\ContaoSecuritySuite\Site\RootPageInspector;

/**
 * Exact, per-installation instructions for the HTTP-header and HTTPS findings the Security Suite
 * cannot fix inside the application: for every conflicting header the observed values, the
 * desired value, the likely source layer and the exact action; for HTTPS the missing prerequisite.
 * Built from the last stored audit observation — no network access.
 */
final class HeaderGuidance implements GuidanceSource
{
    private const KEYS = ['headers.conflicts', 'headers.security_headers', 'headers.hsts', 'headers.https_context'];

    public function __construct(
        private readonly EffectiveHeaderAudit $audit,
        private readonly HeaderConflictAnalyzer $analyzer,
        private readonly RootPageInspector $inspector,
        private readonly RemediationText $text = new RemediationText(),
    ) {
    }

    public function supports(string $checkKey): bool
    {
        return \in_array($checkKey, self::KEYS, true);
    }

    public function guide(FindingRecord $finding): RemediationGuidance
    {
        return match ($finding->checkKey) {
            'headers.conflicts' => $this->conflicts(),
            'headers.https_context' => $this->https(),
            'headers.hsts' => $this->hsts(),
            default => $this->missing(),
        };
    }

    private function conflicts(): RemediationGuidance
    {
        $steps = [];
        $cached = $this->audit->cachedResults();

        foreach ($this->audit->roots() as $root) {
            $observed = $cached[$root->id] ?? null;

            if (null === $observed || !$observed->available) {
                continue;
            }

            $intended = $this->audit->intendedHeaders($root);

            foreach ($this->analyzer->analyze($intended, $observed) as $conflict) {
                $name = $conflict->headerName;
                $values = $observed->headers[strtolower($name)] ?? [];
                $source = $this->likelySource($observed);

                $steps[] = $this->text->t('guide.headerConflict', [
                    $root->label(),
                    $name,
                    [] === $values ? '—' : implode(' | ', array_map(static fn (string $v): string => mb_substr($v, 0, 160), $values)),
                    $intended[$name] ?? $this->text->t('guide.singleValue'),
                    $this->text->t('guide.source.'.$source),
                    $conflict->detail,
                ]);
                $steps[] = $this->text->t('guide.headerAction.'.$source, [$name]);
            }
        }

        return new RemediationGuidance(
            [] === $steps ? [$this->text->t('guide.headerConflictNone')] : $steps,
            '/contao?do=security_suite_headers',
            'openHeaders',
            $this->text->t('guide.reason.externalHeaders'),
        );
    }

    private function missing(): RemediationGuidance
    {
        $steps = [];
        $cached = $this->audit->cachedResults();

        foreach ($this->audit->roots() as $root) {
            $observed = $cached[$root->id] ?? null;

            if (null === $observed || !$observed->available) {
                $steps[] = $this->text->t('guide.headerUnobserved', [$root->label()]);
            }
        }

        $steps[] = $this->text->t('guide.headerMissing');

        return new RemediationGuidance($steps, '/contao?do=security_suite_headers', 'openHeaders');
    }

    private function hsts(): RemediationGuidance
    {
        $steps = [];
        $cached = $this->audit->cachedResults();

        foreach ($this->audit->roots() as $root) {
            $observed = $cached[$root->id] ?? null;

            if ('' === $root->dns) {
                $steps[] = $this->text->t('guide.hstsNoDomain', [$root->label()]);
            } elseif (null === $observed || !$observed->available) {
                $steps[] = $this->text->t('guide.hstsNoProof', [$root->label()]);
            }
        }

        $steps[] = $this->text->t('guide.hstsNext');

        return new RemediationGuidance($steps, '/contao?do=security_suite_headers', 'openHeaders', $this->text->t('guide.reason.hstsPrerequisite'));
    }

    private function https(): RemediationGuidance
    {
        $steps = [];

        foreach ($this->inspector->roots() as $root) {
            if (!$root->useSsl) {
                $steps[] = $this->text->t('guide.httpsRoot', [$root->label()]);
            }
        }

        $steps[] = $this->text->t('guide.httpsCertificate');
        $steps[] = $this->text->t('guide.httpsRedirect');
        $steps[] = $this->text->t('guide.httpsThenSuite');

        return new RemediationGuidance($steps, '/contao?do=security_suite_headers', 'openHeaders', $this->text->t('guide.reason.tlsExternal'));
    }

    /** @return 'cdn'|'webserver'|'unknown' */
    private function likelySource(ObservedHeaders $observed): string
    {
        foreach (['cf-ray', 'x-amz-cf-id', 'x-sucuri-id', 'x-cache', 'via', 'x-served-by', 'x-fastly-request-id'] as $cdn) {
            if (isset($observed->headers[$cdn])) {
                return 'cdn';
            }
        }

        $server = strtolower(implode(' ', $observed->headers['server'] ?? []));

        if (preg_match('/apache|nginx|litespeed|openresty|iis|caddy/', $server)) {
            return 'webserver';
        }

        return 'unknown';
    }
}
