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

use Contao\CoreBundle\Cache\CacheTagManager;
use Doctrine\DBAL\Connection;
use Psr\Log\LoggerInterface;
use Vtinnovations\ContaoSecuritySuite\Clock\Clock;
use Vtinnovations\ContaoSecuritySuite\Enum\EventType;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Persistence\CspBackupRecord;
use Vtinnovations\ContaoSecuritySuite\Persistence\CspBackupRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\CspConfigRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;

/**
 * The native CSP writer. It compiles the Security Suite editor state for one
 * website root and writes the result into that root's native Contao
 * `tl_page` CSP fields — and nothing else.
 *
 * Guarantees:
 *  - the compiled policy is validated first; an invalid policy is never written
 *    ({@see CspException::invalidPolicy});
 *  - `enableCsp = 1`, `cspReportOnly = 0`, `cspReportLog = 0` on apply — CSP is
 *    enforced, reporting and logging stay disabled;
 *  - a snapshot of the previous native state is captured before every change
 *    so it can be restored;
 *  - the `tl_page` write, the backup and the Security-Suite config update run in
 *    one database transaction — they never end up out of sync;
 *  - only the selected root is touched (`WHERE id = :id AND type = 'root'`);
 *  - unrelated `tl_page` columns are preserved (targeted UPDATE of the four CSP
 *    columns plus `tstamp`);
 *  - Contao's page cache tag for the root is invalidated after commit.
 */
final class CspApplicator
{
    private const CSP_COLUMNS = ['enableCsp', 'csp', 'cspReportOnly', 'cspReportLog'];

    public function __construct(
        private readonly Connection $connection,
        private readonly SiteRootProvider $roots,
        private readonly CspPolicyBuilder $builder,
        private readonly CspConfigRepository $configs,
        private readonly CspBackupRepository $backups,
        private readonly SecurityEventRepository $events,
        private readonly Clock $clock,
        private readonly ?CacheTagManager $cacheTagManager = null,
        private readonly ?LoggerInterface $logger = null,
        private readonly ?\Vtinnovations\ContaoSecuritySuite\Edition\EntitlementPolicy $entitlement = null,
    ) {
    }

    /** Defence in depth: the policy-writing operations are Pro, whichever caller reaches them (null = not gated). */
    private function mustBePro(): void
    {
        $this->entitlement?->mustAllow(\Vtinnovations\ContaoSecuritySuite\Edition\EntitlementPolicy::SECURITY_MODULES);
    }

    /**
     * Persist the editor inputs for a root. Does not touch `tl_page` and emits
     * no event. Returns the freshly compiled preview so the screen can show it.
     */
    public function saveDraft(int $pageId, CspBuildRequest $request, string $actor): CspBuildResult
    {
        $this->mustBePro();
        $this->requireRoot($pageId);
        $this->configs->saveDraft($pageId, $request, $actor);

        return $this->builder->build($request);
    }

    /**
     * Compile the saved editor state for a root, validate it, and write it into
     * the native `tl_page` CSP fields (enforced, reporting/logging off).
     */
    public function apply(int $pageId, string $actor, ?CspBuildRequest $request = null): CspActionResult
    {
        $this->mustBePro();
        $root = $this->requireRoot($pageId);
        $config = $this->configs->forPage($pageId);

        // ONE compiled policy: the request the administrator just previewed (when given) or the saved
        // configuration — the very object whose header string is written below.
        $build = $this->builder->build($request ?? $config->toBuildRequest());

        if (!$build->isValid()) {
            throw CspException::invalidPolicy($build->blockingIssues() ?: $build->issues);
        }

        $wasEnabled = $root->enableCsp;
        $policy = $build->headerString;

        $this->connection->transactional(function () use ($pageId, $root, $config, $policy, $actor): void {
            $this->backups->capture($pageId, $root->nativeState(), CspBackupRecord::REASON_BEFORE_APPLY, $config->managed, $actor);

            // Applying the policy IS enabling the feature: the administrator never has to tick Contao's own
            // "enable CSP" checkbox first. Native fields only (enableCsp, csp, cspReportOnly, cspReportLog).
            $this->writeNativeCsp($pageId, [
                'enableCsp' => 1,
                'csp' => $policy,
                'cspReportOnly' => 0,
                'cspReportLog' => 0,
            ]);

            $this->configs->markApplied($pageId, $policy, $actor);

            // Re-read the native row INSIDE the transaction and prove it holds exactly what was meant to be
            // written: a success message never rests on "the query ran". A mismatch rolls everything back.
            $row = $this->connection->fetchAssociative('SELECT enableCsp, csp, cspReportOnly, cspReportLog FROM tl_page WHERE id = :id AND type = \'root\'', ['id' => $pageId]);

            if (false === $row || !(bool) $row['enableCsp'] || (string) $row['csp'] !== $policy || (bool) $row['cspReportOnly'] || (bool) $row['cspReportLog']) {
                throw CspException::verificationFailed($pageId);
            }
        });

        $this->roots->reset();
        $this->invalidateCache($pageId);

        $event = $wasEnabled ? EventType::CspChanged : EventType::CspEnabled;
        $this->recordEvent($event, $root, $actor, [
            'presets' => \count($config->presets),
            'customRules' => $config->hasCustomRules() ? 'present' : 'none',
            'directives' => $this->directiveNames($policy),
        ]);

        return new CspActionResult($event, $root, $policy, !$wasEnabled, $build);
    }

    /**
     * Disable Security-Suite-managed CSP for a root: native `enableCsp = 0`
     * (the policy text is kept so it can be re-enabled), config marked
     * unmanaged. No other root is affected.
     */
    public function disable(int $pageId, string $actor): CspActionResult
    {
        $this->mustBePro();
        $root = $this->requireRoot($pageId);
        $config = $this->configs->forPage($pageId);

        $this->connection->transactional(function () use ($pageId, $root, $config, $actor): void {
            $this->backups->capture($pageId, $root->nativeState(), CspBackupRecord::REASON_BEFORE_DISABLE, $config->managed, $actor);
            $this->writeNativeCsp($pageId, ['enableCsp' => 0]);
            $this->configs->markUnmanaged($pageId, $actor);
        });

        $this->invalidateCache($pageId);
        $this->recordEvent(EventType::CspDisabled, $root, $actor, []);

        return new CspActionResult(EventType::CspDisabled, $root, $root->csp, false);
    }

    /**
     * Restore the earliest recorded pre-Security-Suite native CSP state for a
     * root and mark the config unmanaged.
     */
    public function restore(int $pageId, string $actor): CspActionResult
    {
        $this->mustBePro();
        $root = $this->requireRoot($pageId);
        $backup = $this->backups->originalFor($pageId) ?? throw CspException::noBackup($pageId);
        $config = $this->configs->forPage($pageId);

        $this->connection->transactional(function () use ($pageId, $root, $backup, $config, $actor): void {
            $this->backups->capture($pageId, $root->nativeState(), CspBackupRecord::REASON_BEFORE_RESTORE, $config->managed, $actor);
            $this->writeNativeCsp($pageId, [
                'enableCsp' => $backup->prevEnableCsp ? 1 : 0,
                'csp' => $backup->prevCsp,
                'cspReportOnly' => $backup->prevReportOnly ? 1 : 0,
                'cspReportLog' => $backup->prevReportLog ? 1 : 0,
            ]);
            $this->configs->markUnmanaged($pageId, $actor);
        });

        $this->invalidateCache($pageId);
        $this->recordEvent(EventType::CspRestored, $root, $actor, ['restoredFrom' => $backup->takenAt->format('c')]);

        return new CspActionResult(EventType::CspRestored, $root, $backup->prevCsp, false);
    }

    /**
     * Put one root back into an exact previous state: the native `tl_page` CSP fields and the
     * Security Suite editor configuration, as recorded by a remediation just before it changed
     * them. Unlike {@see self::restore()} (which returns to the earliest pre-Security-Suite
     * state) this undoes only the last change.
     *
     * @param array{enableCsp: bool, csp: string, cspReportOnly: bool, cspReportLog: bool} $nativeState
     */
    public function revertTo(int $pageId, array $nativeState, CspBuildRequest $previousRequest, bool $wasManaged, string $actor): CspActionResult
    {
        $this->mustBePro();
        $root = $this->requireRoot($pageId);
        $config = $this->configs->forPage($pageId);

        $this->connection->transactional(function () use ($pageId, $root, $nativeState, $previousRequest, $wasManaged, $config, $actor): void {
            $this->backups->capture($pageId, $root->nativeState(), CspBackupRecord::REASON_BEFORE_RESTORE, $config->managed, $actor);
            $this->writeNativeCsp($pageId, [
                'enableCsp' => $nativeState['enableCsp'] ? 1 : 0,
                'csp' => $nativeState['csp'],
                'cspReportOnly' => $nativeState['cspReportOnly'] ? 1 : 0,
                'cspReportLog' => $nativeState['cspReportLog'] ? 1 : 0,
            ]);
            $this->configs->saveDraft($pageId, $previousRequest, $actor);

            if (!$wasManaged) {
                $this->configs->markUnmanaged($pageId, $actor);
            } else {
                $this->configs->markApplied($pageId, $nativeState['csp'], $actor);
            }
        });

        $this->invalidateCache($pageId);
        $this->recordEvent(EventType::CspRestored, $root, $actor, ['restoredFrom' => 'remediation rollback']);

        return new CspActionResult(EventType::CspRestored, $root, $nativeState['csp'], false);
    }

    private function requireRoot(int $pageId): SiteRoot
    {
        if ($pageId <= 0) {
            throw CspException::unknownRoot();
        }

        return $this->roots->find($pageId) ?? throw CspException::notARoot($pageId);
    }

    /**
     * @param array<string, int|string> $values only CSP columns, always guarded by type = 'root'
     */
    private function writeNativeCsp(int $pageId, array $values): void
    {
        foreach (array_keys($values) as $column) {
            if (!\in_array($column, self::CSP_COLUMNS, true)) {
                throw new \LogicException('Refusing to write non-CSP column: '.$column);
            }
        }

        $values['tstamp'] = $this->clock->now()->getTimestamp();

        $set = implode(', ', array_map(static fn (string $c): string => $c.' = :'.$c, array_keys($values)));

        $affected = $this->connection->executeStatement(
            'UPDATE tl_page SET '.$set." WHERE id = :pageId AND type = 'root'",
            $values + ['pageId' => $pageId],
        );

        if (0 === $affected) {
            throw CspException::notARoot($pageId);
        }
    }

    private function invalidateCache(int $pageId): void
    {
        // The in-request memoised root list is now stale — a remediation verification re-runs the
        // CSP check in the same request and must see the change we just wrote.
        $this->roots->reset();

        try {
            $this->cacheTagManager?->invalidateTags(['contao.db.tl_page.'.$pageId, 'contao.db.tl_page']);
        } catch (\Throwable $e) {
            $this->logger?->warning('Security Suite could not invalidate the page cache tag after a CSP change.', ['page' => $pageId, 'message' => $e->getMessage()]);
        }
    }

    /**
     * @param array<string, scalar> $metadata
     */
    private function recordEvent(EventType $type, SiteRoot $root, string $actor, array $metadata): void
    {
        $verb = match ($type) {
            EventType::CspEnabled => 'enabled',
            EventType::CspChanged => 'updated',
            EventType::CspDisabled => 'disabled',
            EventType::CspRestored => 'restored',
            default => 'changed',
        };

        $this->events->recordEvent(
            $type,
            EventType::CspDisabled === $type ? Severity::Warning : Severity::Info,
            'info',
            'security_suite',
            \sprintf('CSP %s for "%s" by %s', $verb, $root->label(), $actor),
            ['actor' => $actor, 'pageId' => $root->id, 'root' => $root->label()] + $metadata,
        );
    }

    private function directiveNames(string $policy): string
    {
        $names = [];

        foreach (array_filter(array_map('trim', explode(';', $policy))) as $part) {
            $names[] = explode(' ', $part, 2)[0];
        }

        return implode(', ', $names);
    }
}
