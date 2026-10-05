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

namespace Vtinnovations\ContaoSecuritySuite\Headers;

use Contao\CoreBundle\Cache\CacheTagManager;
use Psr\Log\LoggerInterface;
use Vtinnovations\ContaoSecuritySuite\Clock\Clock;
use Vtinnovations\ContaoSecuritySuite\Csp\SiteRootProvider;
use Vtinnovations\ContaoSecuritySuite\Enum\EventType;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;

/**
 * The state-changing header operations for one website root: save the editor
 * draft, apply it (which activates the application-level response listener for
 * that root) and disable Security-Suite header management.
 *
 * It writes only to the suite's own table — it never edits .htaccess, the web
 * server config or tl_page. The response listener does the actual injection at
 * request time, and only for headers not already present.
 */
final class HeaderApplicator
{
    public function __construct(
        private readonly HeaderConfigRepository $configs,
        private readonly SiteRootProvider $roots,
        private readonly HeaderPresetRegistry $presets,
        private readonly SecurityEventRepository $events,
        private readonly Clock $clock,
        private readonly ?CacheTagManager $cacheTagManager = null,
        private readonly ?LoggerInterface $logger = null,
        private readonly ?\Vtinnovations\ContaoSecuritySuite\Edition\EntitlementPolicy $entitlement = null,
    ) {
    }

    /** Defence in depth: header configuration is Pro, whichever caller reaches it (null = not gated). */
    private function mustBePro(): void
    {
        $this->entitlement?->mustAllow(\Vtinnovations\ContaoSecuritySuite\Edition\EntitlementPolicy::SECURITY_MODULES);
    }

    public function saveDraft(int $pageId, string $preset, AppHeaderPolicy $policy, string $actor): void
    {
        $this->mustBePro();
        $this->configs->saveDraft($pageId, $preset, $this->resolvePolicy($preset, $policy), $actor);
    }

    public function apply(int $pageId, string $preset, AppHeaderPolicy $policy, string $actor): HeaderActionResult
    {
        $this->mustBePro();
        $root = $this->requireRoot($pageId);
        $before = $this->configs->forPage($pageId);
        $effective = $this->resolvePolicy($preset, $policy);

        $this->configs->markApplied($pageId, $preset, $effective, $actor);
        $this->invalidate($pageId);

        $this->events->recordEvent(
            EventType::HeaderConfigApplied,
            Severity::Info,
            'info',
            'headers',
            \sprintf('Security headers applied for "%s" by %s', $root->label(), $actor),
            ['pageId' => $pageId, 'preset' => $preset, 'headers' => implode(', ', array_keys($effective->compile()))],
        );

        return new HeaderActionResult($root, !$before->managed);
    }

    public function disable(int $pageId, string $actor): HeaderActionResult
    {
        $this->mustBePro();
        $root = $this->requireRoot($pageId);
        $this->configs->markUnmanaged($pageId, $actor);
        $this->invalidate($pageId);

        $this->events->recordEvent(
            EventType::HeaderConfigDisabled,
            Severity::Info,
            'info',
            'headers',
            \sprintf('Security Suite header management disabled for "%s" by %s', $root->label(), $actor),
            ['pageId' => $pageId],
        );

        return new HeaderActionResult($root, false);
    }

    private function resolvePolicy(string $preset, AppHeaderPolicy $policy): AppHeaderPolicy
    {
        return $this->presets->isPreset($preset) ? $this->presets->apply($preset, $policy) : $policy;
    }

    private function requireRoot(int $pageId): \Vtinnovations\ContaoSecuritySuite\Csp\SiteRoot
    {
        $root = $this->roots->find($pageId);

        if (null === $root) {
            throw new \RuntimeException('Website root '.$pageId.' does not exist.');
        }

        return $root;
    }

    private function invalidate(int $pageId): void
    {
        try {
            $this->cacheTagManager?->invalidateTags(['contao.db.tl_page.'.$pageId, 'contao.db.tl_page']);
        } catch (\Throwable $e) {
            $this->logger?->warning('Security Suite could not invalidate the page cache after a header change.', ['message' => $e->getMessage()]);
        }
    }
}
