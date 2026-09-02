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

namespace Vtinnovations\ContaoSecuritySuite\Dashboard;

use Vtinnovations\ContaoSecuritySuite\Enum\ControlStatus;
use Vtinnovations\ContaoSecuritySuite\Enum\SecurityDiscipline;
use Vtinnovations\ContaoSecuritySuite\Extensions\AuditReport;
use Vtinnovations\ContaoSecuritySuite\Extensions\DependencyAudit;
use Vtinnovations\ContaoSecuritySuite\Files\FileBaselineRepository;
use Vtinnovations\ContaoSecuritySuite\Files\FileSecurityScanner;
use Vtinnovations\ContaoSecuritySuite\Model\CspSummary;
use Vtinnovations\ContaoSecuritySuite\Model\SecurityControl;
use Vtinnovations\ContaoSecuritySuite\Navigation\SecuritySuiteModule;
use Vtinnovations\ContaoSecuritySuite\Persistence\CspConfigRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\SnapshotRepository;
use Vtinnovations\ContaoSecuritySuite\Security\BackendUserSnapshot;
use Vtinnovations\ContaoSecuritySuite\Security\BackendUserStats;
use Vtinnovations\ContaoSecuritySuite\Site\HstsState;
use Vtinnovations\ContaoSecuritySuite\Site\RootPageInspector;

/**
 * Builds the "Security controls" overview and the CSP summary from live
 * configuration. Controls the suite does not yet evaluate are reported as
 * "Not monitored yet" — never as Healthy.
 */
final class ControlSectionBuilder
{
    public function __construct(
        private readonly BackendUserStats $userStats,
        private readonly RootPageInspector $roots,
        private readonly HstsState $hsts,
        private readonly CspConfigRepository $cspConfigs,
        private readonly SnapshotRepository $snapshots,
        private readonly FindingRepository $findings,
        private readonly FileBaselineRepository $fileBaseline,
    ) {
    }

    public function build(): ControlSection
    {
        $roots = $this->roots->roots();
        $userSnapshot = $this->userStats->snapshot();

        $enforcing = \count(array_filter($roots, static fn ($r): bool => 'enforce' === $r->cspModeKey()));
        $reportOnly = \count(array_filter($roots, static fn ($r): bool => 'reportOnly' === $r->cspModeKey()));
        $configured = $enforcing + $reportOnly;
        $httpRoots = \count(array_filter($roots, static fn ($r): bool => !$r->useSsl));

        return new ControlSection(
            controls: [
                $this->cspControl($roots, $enforcing, $reportOnly, $configured),
                $this->hstsControl(),
                $this->twoFactorControl($userSnapshot),
                $this->httpsControl(\count($roots), $httpRoots),
                $this->requestTokenControl(),
                $this->securityHeadersControl(),
                $this->fileIntegrityControl(),
                $this->vulnerabilityControl(),
                $this->notMonitored('login_protection', 'loginProtection', SecurityDiscipline::Protect, SecuritySuiteModule::Login->value),
            ],
            csp: $this->cspSummary($roots, $enforcing, $reportOnly, $configured),
        );
    }

    /**
     * @param list<\Vtinnovations\ContaoSecuritySuite\Site\RootPage> $roots
     */
    private function cspControl(array $roots, int $enforcing, int $reportOnly, int $configured): SecurityControl
    {
        $total = \count($roots);

        [$status, $state, $stateKey, $stateArgs] = match (true) {
            0 === $total => [ControlStatus::NotConfigured, 'No website roots', 'noRoots', []],
            $enforcing === $total => [ControlStatus::Healthy, \sprintf('Enforcing on all %d roots', $total), 'cspEnforcingAll', [$total]],
            $configured === 0 => [ControlStatus::NeedsAttention, 'Not configured', 'notConfigured', []],
            $reportOnly > 0 => [ControlStatus::NeedsAttention, \sprintf('Report-Only on %d of %d roots', $reportOnly, $total), 'cspReportOnlySome', [$reportOnly, $total]],
            default => [ControlStatus::NeedsAttention, \sprintf('Enforcing on %d of %d roots', $enforcing, $total), 'cspEnforcingSome', [$enforcing, $total]],
        };

        return new SecurityControl('csp', 'csp', $status, $state, null, SecurityDiscipline::Audit, SecuritySuiteModule::Csp->value, $stateKey, $stateArgs);
    }

    private function hstsControl(): SecurityControl
    {
        return new SecurityControl(
            'hsts',
            'hsts',
            $this->hsts->isEnabled() ? ControlStatus::Healthy : ControlStatus::Disabled,
            $this->hsts->isEnabled() ? 'Enabled' : 'Disabled',
            null,
            SecurityDiscipline::Audit,
            SecuritySuiteModule::Headers->value,
            $this->hsts->isEnabled() ? 'enabled' : 'disabled',
        );
    }

    private function twoFactorControl(BackendUserSnapshot $s): SecurityControl
    {
        if (!$s->available) {
            return new SecurityControl('backend_2fa', 'backend2fa', ControlStatus::Unknown, 'User table unreadable', null, SecurityDiscipline::Audit, SecuritySuiteModule::Users->value, 'userTableUnreadable');
        }

        if ($s->enforceBackendTwoFactor) {
            return new SecurityControl('backend_2fa', 'backend2fa', ControlStatus::Healthy, 'Enforced for all users', 100, SecurityDiscipline::Audit, SecuritySuiteModule::Users->value, 'twofaEnforcedAll');
        }

        $status = $s->activeAdminsWithoutTwoFactor() > 0
            ? ControlStatus::NeedsAttention
            : ($s->activeUsersWithoutTwoFactor() > 0 ? ControlStatus::NeedsAttention : ControlStatus::Healthy);

        return new SecurityControl(
            'backend_2fa',
            'backend2fa',
            $status,
            \sprintf('%d of %d active users', $s->activeTwoFactorUsers, $s->active),
            $s->twoFactorCoveragePercent(),
            SecurityDiscipline::Audit,
            SecuritySuiteModule::Users->value,
            'twofaActiveUsers',
            [$s->activeTwoFactorUsers, $s->active],
        );
    }

    private function httpsControl(int $totalRoots, int $httpRoots): SecurityControl
    {
        [$status, $state, $stateKey, $stateArgs] = match (true) {
            0 === $totalRoots => [ControlStatus::NotConfigured, 'No website roots', 'noRoots', []],
            0 === $httpRoots => [ControlStatus::Healthy, 'All roots use https://', 'httpsAll', []],
            default => [ControlStatus::NeedsAttention, \sprintf('%d of %d roots on http://', $httpRoots, $totalRoots), 'httpsSome', [$httpRoots, $totalRoots]],
        };

        return new SecurityControl('https', 'https', $status, $state, null, SecurityDiscipline::Audit, SecuritySuiteModule::Headers->value, $stateKey, $stateArgs);
    }

    private function requestTokenControl(): SecurityControl
    {
        // Reflect the real state from the persisted finding for the
        // request-token check, rather than assuming it is healthy.
        $open = $this->openFindingSeverity(['authentication.request_token']);

        [$status, $state, $stateKey, $stateArgs] = null !== $open
            ? [ControlStatus::Disabled, ucfirst($open).' finding open', 'findingOpen', [$open]]
            : [ControlStatus::Healthy, 'Active', 'active', []];

        return new SecurityControl(
            'request_token',
            'requestToken',
            $status,
            $state,
            null !== $open ? null : 100,
            SecurityDiscipline::Audit,
            SecuritySuiteModule::System->value,
            $stateKey,
            $stateArgs,
        );
    }

    private function notMonitored(string $id, string $nameKey, SecurityDiscipline $discipline, string $module): SecurityControl
    {
        return new SecurityControl($id, $nameKey, ControlStatus::NotMonitored, 'Not monitored yet', null, $discipline, $module, 'notMonitoredYet');
    }

    private function securityHeadersControl(): SecurityControl
    {
        $module = SecuritySuiteModule::Headers->value;
        $keys = ['headers.security_headers', 'headers.conflicts'];
        $open = $this->openFindingSeverity($keys);

        if (null !== $open) {
            return new SecurityControl('security_headers', 'securityHeaders', ControlStatus::NeedsAttention, ucfirst($open).' finding open', null, SecurityDiscipline::Audit, $module, 'findingOpen', [$open]);
        }

        // A stored effective-header snapshot means the audit has actually run.
        if ([] !== $this->snapshots->allOfKind('headers.effective')) {
            return new SecurityControl('security_headers', 'securityHeaders', ControlStatus::Healthy, 'Audited, no issues', null, SecurityDiscipline::Audit, $module, 'auditedNoIssues');
        }

        return $this->notMonitored('security_headers', 'securityHeaders', SecurityDiscipline::Audit, $module);
    }

    private function fileIntegrityControl(): SecurityControl
    {
        $module = SecuritySuiteModule::Files->value;
        $open = $this->openFindingSeverity(['files.integrity', 'files.sensitive_exposure', 'files.suspicious', 'files.permissions']);

        if (null !== $open) {
            return new SecurityControl('file_integrity', 'fileIntegrity', ControlStatus::NeedsAttention, ucfirst($open).' finding open', null, SecurityDiscipline::Audit, $module, 'findingOpen', [$open]);
        }

        if (!$this->fileBaseline->isEstablished()) {
            return new SecurityControl('file_integrity', 'fileIntegrity', ControlStatus::NotConfigured, 'No baseline established', null, SecurityDiscipline::Audit, $module, 'noBaseline');
        }

        if (null !== $this->snapshots->latest(FileSecurityScanner::SNAPSHOT_KIND)) {
            return new SecurityControl('file_integrity', 'fileIntegrity', ControlStatus::Healthy, 'Baseline established, no changes', null, SecurityDiscipline::Audit, $module, 'baselineNoChanges');
        }

        return new SecurityControl('file_integrity', 'fileIntegrity', ControlStatus::NotConfigured, 'Baseline established, not scanned', null, SecurityDiscipline::Audit, $module, 'baselineNotScanned');
    }

    private function vulnerabilityControl(): SecurityControl
    {
        $module = SecuritySuiteModule::Extensions->value;
        $snapshot = $this->snapshots->latest(DependencyAudit::SNAPSHOT_KIND);

        if (null === $snapshot) {
            return $this->notMonitored('vulnerability_monitoring', 'vulnerabilityMonitoring', SecurityDiscipline::Audit, $module);
        }

        return match ($snapshot->status) {
            'vulnerable' => new SecurityControl('vulnerability_monitoring', 'vulnerabilityMonitoring', ControlStatus::NeedsAttention, $snapshot->summary, null, SecurityDiscipline::Audit, $module),
            'clean' => new SecurityControl('vulnerability_monitoring', 'vulnerabilityMonitoring', ControlStatus::Healthy, 'No known vulnerabilities', null, SecurityDiscipline::Audit, $module, 'noVulnerabilities'),
            AuditReport::UNAVAILABLE, AuditReport::FAILED => new SecurityControl('vulnerability_monitoring', 'vulnerabilityMonitoring', ControlStatus::Unknown, 'Audit could not run', null, SecurityDiscipline::Audit, $module, 'auditCouldNotRun'),
            default => $this->notMonitored('vulnerability_monitoring', 'vulnerabilityMonitoring', SecurityDiscipline::Audit, $module),
        };
    }

    /**
     * The highest open-finding severity among the given check keys, or null.
     *
     * @param list<string> $checkKeys
     */
    private function openFindingSeverity(array $checkKeys): ?string
    {
        $highest = null;
        $rank = ['critical' => 4, 'high' => 3, 'warning' => 2, 'medium' => 2, 'low' => 1];

        foreach ($this->findings->openFindings() as $finding) {
            if (!\in_array($finding->checkKey, $checkKeys, true)) {
                continue;
            }

            $severity = $finding->severity->value;

            if (null === $highest || ($rank[$severity] ?? 0) > ($rank[$highest] ?? 0)) {
                $highest = $severity;
            }
        }

        return $highest;
    }

    /**
     * @param list<\Vtinnovations\ContaoSecuritySuite\Site\RootPage> $roots
     */
    private function cspSummary(array $roots, int $enforcing, int $reportOnly, int $configured): CspSummary
    {
        $total = \count($roots);

        $modeKey = match (true) {
            0 === $total || 0 === $configured => 'off',
            $enforcing === $total => 'enforce',
            default => 'reportOnly',
        };

        $managedIds = [];

        foreach ($this->cspConfigs->allManaged() as $config) {
            $managedIds[$config->pageId] = true;
        }

        $enabled = \count(array_filter($roots, static fn ($r): bool => $r->cspEnabled));

        return new CspSummary(
            modeKey: $modeKey,
            configured: $configured > 0,
            totalRoots: $total,
            enabledRoots: $enabled,
            enforcedRoots: $enforcing,
            managedRoots: \count(array_filter($roots, static fn ($r): bool => isset($managedIds[$r->id]))),
            roots: array_map(static fn ($r): array => [
                'label' => $r->label(),
                'mode' => $r->cspModeKey(),
                'managed' => isset($managedIds[$r->id]),
            ], $roots),
            targetModule: SecuritySuiteModule::Csp->value,
        );
    }
}
