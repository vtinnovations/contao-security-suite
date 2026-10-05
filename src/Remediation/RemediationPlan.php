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

/**
 * The remediation summary shown before a bulk "Fix all" run: what will be fixed
 * automatically, what needs an explicit confirmation and what remains for the
 * administrator (#9, #10). Manual items are always shown but never executed
 * automatically (#29).
 */
final readonly class RemediationPlan
{
    /**
     * @param list<RemediationPlanItem> $safe
     * @param list<RemediationPlanItem> $confirm
     * @param list<RemediationPlanItem> $manual
     */
    public function __construct(
        public string $scope,
        public ?string $category,
        public array $safe,
        public array $confirm,
        public array $manual,
        /** The Security Suite section module key when this is a section-scoped plan (#6). */
        public ?string $section = null,
    ) {
    }

    public function totalOpen(): int
    {
        return \count($this->safe) + \count($this->confirm) + \count($this->manual);
    }

    /**
     * Items the Suite cannot run itself but can guide to completion: assisted checks and an
     * automatic fix that is not currently runnable (a prerequisite is missing).
     *
     * @return list<RemediationPlanItem>
     */
    public function review(): array
    {
        return array_values(array_filter(
            $this->manual,
            static fn (RemediationPlanItem $i): bool => \Vtinnovations\ContaoSecuritySuite\Enum\RemediationClass::Assisted === $i->class
                || ($i->class->isAutomatic() && !$i->eligible),
        ));
    }

    /**
     * Items that genuinely need a person or infrastructure the application cannot reach.
     *
     * @return list<RemediationPlanItem>
     */
    public function manualOnly(): array
    {
        $review = array_map(static fn (RemediationPlanItem $i): int => $i->finding->id, $this->review());

        return array_values(array_filter($this->manual, static fn (RemediationPlanItem $i): bool => !\in_array($i->finding->id, $review, true)));
    }

    public function autoFixableCount(): int
    {
        return \count($this->safe) + \count($this->confirm);
    }

    public function hasAnythingToFix(): bool
    {
        return [] !== $this->safe || [] !== $this->confirm;
    }

    /**
     * @return list<int> finding ids selected by default (the safe ones)
     */
    public function defaultSelection(): array
    {
        return array_map(static fn (RemediationPlanItem $i): int => $i->finding->id, $this->safe);
    }

    /**
     * @return list<int> every finding id that is eligible for automatic remediation
     */
    public function allAutoFixableIds(): array
    {
        return array_map(
            static fn (RemediationPlanItem $i): int => $i->finding->id,
            [...$this->safe, ...$this->confirm],
        );
    }
}
