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

use Vtinnovations\ContaoSecuritySuite\Check\CheckCategory;
use Vtinnovations\ContaoSecuritySuite\Clock\Clock;
use Vtinnovations\ContaoSecuritySuite\Enum\RemediationType;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingCriteria;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingHistoryRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRepository;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationCoordinator;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationInsight;

/**
 * Read side of the Security Issues screen. Builds the filtered/paginated list
 * view and the single-finding detail view from the persisted finding store —
 * the same store the dashboard reads, so counts never diverge (#12).
 *
 * A lapsed risk acceptance is reconciled to "open" on every load so the screen
 * (and its counts) reflect reality even between scans.
 */
final class FindingListService
{
    public function __construct(
        private readonly FindingRepository $findings,
        private readonly FindingHistoryRepository $history,
        private readonly Clock $clock,
        private readonly ?RemediationCoordinator $remediation = null,
        private readonly ?RemediationInsight $remediationInsight = null,
    ) {
    }

    public function list(FindingCriteria $criteria): FindingListView
    {
        $this->findings->expireLapsedRiskAcceptances($this->clock->now());

        $stats = $this->findings->stats();

        $detail = null !== $criteria->findingId ? $this->detail($criteria->findingId) : null;

        $page = $this->findings->query($criteria);

        return new FindingListView(
            criteria: $criteria,
            page: $page,
            stats: $stats,
            categoryOptions: $this->categoryOptions(),
            hasAnyFindings: $stats->open + $stats->remediationPending + $stats->resolved + $stats->ignored + $stats->riskAccepted > 0,
            monitoringSince: null,
            detail: $detail,
            remediation: $this->remediationCounts($criteria),
            plan: $criteria->showPlan ? $this->remediation?->buildPlan(
                null !== $criteria->category ? 'category:'.$criteria->category : 'global',
                $criteria->category,
            ) : null,
            rowRemediation: $this->remediation?->rowRemediation($page->items) ?? [],
        );
    }

    private function remediationCounts(FindingCriteria $criteria): ?\Vtinnovations\ContaoSecuritySuite\Remediation\RemediationCounts
    {
        if (null === $this->remediationInsight) {
            return null;
        }

        return null !== $criteria->category
            ? $this->remediationInsight->forCategory($criteria->category)
            : $this->remediationInsight->global();
    }

    /**
     * @return list<array{value: string, labelKey: string}>
     */
    private function categoryOptions(): array
    {
        return array_map(
            static fn (string $category): array => ['value' => $category, 'labelKey' => CheckCategory::labelKey($category)],
            $this->findings->categoriesInUse(),
        );
    }

    public function detail(int $findingId): ?FindingDetailView
    {
        $finding = $this->findings->find($findingId);

        if (null === $finding) {
            return null;
        }

        return new FindingDetailView(
            finding: $finding,
            history: $this->history->forFinding($findingId),
            recommendedActionKey: match ($finding->remediationType) {
                RemediationType::Automatic => 'automatic',
                RemediationType::Guided => 'guided',
                RemediationType::Manual => 'manual',
                RemediationType::None => 'none',
            },
            riskAcceptanceLapsed: $finding->riskAcceptanceLapsed($this->clock->now()),
            remediation: $this->remediation?->previewFinding($findingId),
        );
    }
}
