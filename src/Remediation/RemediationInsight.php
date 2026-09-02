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

namespace Vtinnovations\ContaoSecuritySuite\Remediation;

use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRecord;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRepository;

/**
 * The shared per-section / global remediation counts (#12, #31): how many open
 * findings there are, how many the Suite can fix automatically, and how many
 * need a person. Every screen that shows a "Fix all" affordance reads these —
 * the numbers are never hard-coded in a template.
 */
final class RemediationInsight
{
    public function __construct(
        private readonly FindingRepository $findings,
        private readonly RemediationRegistry $registry,
    ) {
    }

    public function global(): RemediationCounts
    {
        return $this->countFor($this->findings->openFindings());
    }

    public function forCategory(string $category): RemediationCounts
    {
        return $this->countFor(array_values(array_filter(
            $this->findings->openFindings(),
            static fn (FindingRecord $f): bool => $f->category === $category,
        )));
    }

    /**
     * The counts for one Security Suite section — every finding category it owns (#6, #22).
     */
    public function forSection(\Vtinnovations\ContaoSecuritySuite\Navigation\SecuritySuiteModule $module): RemediationCounts
    {
        $categories = $module->findingCategories();

        return $this->countFor(array_values(array_filter(
            $this->findings->openFindings(),
            static fn (FindingRecord $f): bool => \in_array($f->category, $categories, true),
        )));
    }

    /**
     * @param list<FindingRecord> $findings
     */
    private function countFor(array $findings): RemediationCounts
    {
        $open = \count($findings);
        $autoFixable = 0;
        $manual = 0;

        foreach ($findings as $finding) {
            $handler = $this->registry->handlerFor($finding);
            $class = $handler?->class() ?? $this->registry->catalog()->classFor($finding->checkKey);

            if (null !== $handler && $class->isAutomatic() && $handler->canRun($finding)->eligible) {
                ++$autoFixable;

                continue;
            }

            ++$manual;
        }

        return new RemediationCounts($open, $autoFixable, $manual);
    }
}
