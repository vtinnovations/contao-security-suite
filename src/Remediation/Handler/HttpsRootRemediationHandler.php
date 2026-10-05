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

use Contao\CoreBundle\Cache\CacheTagManager;
use Doctrine\DBAL\Connection;
use Symfony\Component\HttpFoundation\RequestStack;
use Vtinnovations\ContaoSecuritySuite\Check\Checks\HttpsContextCheck;
use Vtinnovations\ContaoSecuritySuite\Csp\SiteRootProvider;
use Vtinnovations\ContaoSecuritySuite\Enum\RemediationClass;
use Vtinnovations\ContaoSecuritySuite\Headers\EffectiveHeaderAudit;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRecord;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationApplication;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationEligibility;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationPreview;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationText;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationVerification;
use Vtinnovations\ContaoSecuritySuite\Remediation\VerifiesRemediation;
use Vtinnovations\ContaoSecuritySuite\Site\RootPage;
use Vtinnovations\ContaoSecuritySuite\Site\RootPageInspector;

/**
 * AUTO_CONFIRM: switch Contao's "Use SSL" (`tl_page.useSSL`) on for the website roots that still
 * generate http:// URLs — the one HTTPS setting that lives in the application.
 *
 * It is deliberately limited to what the application owns. It refuses when:
 *  - the administrator is currently on a plain-HTTP backend (the problem is then the web
 *    server / certificate, which no application setting can repair — the guidance says so);
 *  - there is no evidence that `https://` works for a root (the last audit scan could not
 *    fetch its live https:// response). Forcing https:// URLs onto a site without working
 *    HTTPS would break it.
 *
 * It never edits the web-server configuration, a certificate, a redirect rule or a proxy.
 * Rollback restores the exact previous flag per root.
 */
final class HttpsRootRemediationHandler extends AbstractRemediationHandler implements VerifiesRemediation
{
    public function __construct(
        private readonly RootPageInspector $inspector,
        private readonly SiteRootProvider $siteRoots,
        private readonly EffectiveHeaderAudit $audit,
        private readonly RequestStack $requestStack,
        private readonly Connection $connection,
        private readonly HttpsContextCheck $check,
        private readonly ?CacheTagManager $cacheTagManager = null,
        ?RemediationText $text = null,
    ) {
        $this->useText($text);
    }

    public function key(): string
    {
        return 'headers.https_root_ssl';
    }

    public function class(): RemediationClass
    {
        return RemediationClass::AutoConfirm;
    }

    public function supports(FindingRecord $finding): bool
    {
        return 'headers.https_context' === $finding->checkKey;
    }

    public function labelKey(): string
    {
        return 'fixHttps';
    }

    public function preview(FindingRecord $finding): RemediationPreview
    {
        $targets = $this->targets();

        return new RemediationPreview(
            class: RemediationClass::AutoConfirm,
            currentState: $this->t('https.current', [\count($targets), implode(', ', array_map(static fn (RootPage $r): string => $r->label(), $targets))]),
            proposedState: $this->t('https.proposed'),
            whyItHelps: $this->t('https.why'),
            compatibilityImpact: $this->t('https.compat'),
            rollbackAvailable: true,
            changes: array_map(fn (RootPage $r): string => $this->t('https.change', [$r->label()]), $targets),
            verification: $this->t('https.verify'),
        );
    }

    public function canRun(FindingRecord $finding): RemediationEligibility
    {
        if (false === $this->backendSecure()) {
            return RemediationEligibility::no($this->t('https.backendHttp'));
        }

        $targets = $this->targets();

        if ([] === $targets) {
            return RemediationEligibility::no($this->t('https.nothing'));
        }

        $unproven = $this->unproven($targets);

        if ([] !== $unproven) {
            return RemediationEligibility::no($this->t('https.noProof', [implode(', ', $unproven)]));
        }

        return RemediationEligibility::yes();
    }

    public function apply(FindingRecord $finding, string $actor): RemediationApplication
    {
        $targets = $this->targets();

        if (false === $this->backendSecure() || [] === $targets || [] !== $this->unproven($targets)) {
            return RemediationApplication::noop($this->t('https.nothing'));
        }

        $changes = [];
        $ids = [];
        $now = time();

        foreach ($targets as $root) {
            $this->connection->update('tl_page', ['useSSL' => '1', 'tstamp' => $now], ['id' => $root->id, 'type' => 'root']);
            $ids[] = $root->id;
            $changes[] = $this->t('https.change', [$root->label()]);
        }

        $this->invalidate($ids);
        $this->inspector->reset();
        $this->siteRoots->reset();

        return new RemediationApplication($this->t('https.summary', [\count($ids)]), $changes, true, ['roots' => $ids]);
    }

    public function verify(FindingRecord $finding): RemediationVerification
    {
        $this->inspector->reset();
        $this->siteRoots->reset();

        return $this->check->run()->producesFinding()
            ? RemediationVerification::failed('a website root still generates http:// URLs or the backend is not on HTTPS')
            : RemediationVerification::verified();
    }

    public function rollback(FindingRecord $finding, array $snapshot, string $actor): void
    {
        $ids = $snapshot['roots'] ?? [];

        if (!\is_array($ids) || [] === $ids) {
            throw new \RuntimeException('No previous website-root setting was recorded.');
        }

        foreach ($ids as $id) {
            $this->connection->update('tl_page', ['useSSL' => '', 'tstamp' => time()], ['id' => (int) $id, 'type' => 'root']);
        }

        $this->invalidate(array_map('intval', $ids));
        $this->inspector->reset();
        $this->siteRoots->reset();
    }

    /**
     * @return list<RootPage>
     */
    private function targets(): array
    {
        return array_values(array_filter($this->inspector->roots(), static fn (RootPage $r): bool => !$r->useSsl));
    }

    /**
     * Roots with no stored evidence that https:// works (no network access here).
     *
     * @param list<RootPage> $targets
     *
     * @return list<string>
     */
    private function unproven(array $targets): array
    {
        $cached = $this->audit->cachedResults();
        $out = [];

        foreach ($targets as $root) {
            $observed = $cached[$root->id] ?? null;
            $finalUrl = (string) ($observed?->finalUrl ?? $observed?->url ?? '');

            if ('' === $root->dns || null === $observed || !$observed->available || !str_starts_with(strtolower($finalUrl), 'https://')) {
                $out[] = $root->label();
            }
        }

        return $out;
    }

    private function backendSecure(): ?bool
    {
        return $this->requestStack->getMainRequest()?->isSecure();
    }

    /**
     * @param list<int> $ids
     */
    private function invalidate(array $ids): void
    {
        try {
            $tags = ['contao.db.tl_page'];

            foreach ($ids as $id) {
                $tags[] = 'contao.db.tl_page.'.$id;
            }

            $this->cacheTagManager?->invalidateTags($tags);
        } catch (\Throwable) {
            // cache invalidation is best-effort
        }
    }
}
