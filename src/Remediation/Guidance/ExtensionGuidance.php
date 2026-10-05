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

use Vtinnovations\ContaoSecuritySuite\Extensions\AuditReport;
use Vtinnovations\ContaoSecuritySuite\Extensions\ComposerInventory;
use Vtinnovations\ContaoSecuritySuite\Extensions\ComposerIntegrityAnalyzer;
use Vtinnovations\ContaoSecuritySuite\Extensions\DependencyAudit;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRecord;
use Vtinnovations\ContaoSecuritySuite\Remediation\GuidanceSource;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationGuidance;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationText;

/**
 * Exact Composer guidance for the dependency findings.
 *
 *  - vulnerable package: direct or transitive, the parent that pulls a transitive one in, and
 *    the exact constrained Composer command (never an unrestricted `composer update`);
 *  - abandoned package: the replacement Composer names and the exact steps;
 *  - Composer integrity: why the Suite cannot repair it and what to run.
 */
final class ExtensionGuidance implements GuidanceSource
{
    private const KEYS = ['extensions.known_vulnerabilities', 'extensions.abandoned', 'extensions.composer_integrity'];

    public function __construct(
        private readonly DependencyAudit $audit,
        private readonly ComposerInventory $inventory,
        private readonly ComposerIntegrityAnalyzer $integrity,
        private readonly string $projectDir,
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
            'extensions.known_vulnerabilities' => $this->vulnerable(),
            'extensions.abandoned' => $this->abandoned(),
            default => $this->integrityGuide(),
        };
    }

    private function vulnerable(): RemediationGuidance
    {
        $report = $this->audit->cached();
        $steps = [];
        $direct = [];
        $parents = $this->parents();

        foreach ($this->inventory->packages() as $package) {
            if ($package->direct) {
                $direct[$package->name] = true;
            }
        }

        if (null === $report || AuditReport::COMPLETED !== $report->status) {
            $steps[] = $this->text->t('guide.vulnerable.noAudit');
        } else {
            $names = array_values(array_unique(array_map(static fn ($a): string => $a->packageName, $report->advisories)));

            foreach ($names as $name) {
                if (isset($direct[$name])) {
                    $steps[] = $this->text->t('guide.vulnerable.direct', [$name, $name]);
                } else {
                    $parent = $parents[$name] ?? [];
                    $steps[] = [] === $parent
                        ? $this->text->t('guide.vulnerable.transitiveUnknown', [$name, $name])
                        : $this->text->t('guide.vulnerable.transitive', [$name, implode(', ', \array_slice($parent, 0, 4)), $name, $parent[0]]);
                }
            }
        }

        $steps[] = $this->text->t('guide.vulnerable.after');

        return new RemediationGuidance($steps, '/contao?do=security_suite_extensions', 'openExtensions', $this->text->t('guide.reason.compatibility'));
    }

    private function abandoned(): RemediationGuidance
    {
        $steps = [];

        foreach ($this->inventory->abandoned() as $package) {
            if (null !== $package->replacement && '' !== $package->replacement) {
                $steps[] = $package->direct
                    ? $this->text->t('guide.abandoned.directReplace', [$package->name, $package->replacement, $package->replacement, $package->name])
                    : $this->text->t('guide.abandoned.transitiveReplace', [$package->name, $package->replacement]);
            } else {
                $steps[] = $package->direct
                    ? $this->text->t('guide.abandoned.directNone', [$package->name])
                    : $this->text->t('guide.abandoned.transitiveNone', [$package->name]);
            }
        }

        $steps[] = $this->text->t('guide.abandoned.after');

        return new RemediationGuidance($steps, '/contao?do=security_suite_extensions', 'openExtensions', $this->text->t('guide.reason.abandoned'));
    }

    private function integrityGuide(): RemediationGuidance
    {
        $report = $this->integrity->analyze();
        $steps = $report->issues;

        if (!$report->composerJsonValid) {
            $steps[] = $this->text->t('guide.composerIntegrity.invalidJson');
        } elseif (!$report->composerLockPresent) {
            $steps[] = $this->text->t('guide.composerIntegrity.noLock');
        } else {
            $steps[] = $this->text->t('guide.composerIntegrity.install');
        }

        return new RemediationGuidance($steps, '/contao?do=security_suite_extensions', 'openExtensions', $this->text->t('guide.reason.composerIntegrity'));
    }

    /**
     * Which installed packages require a given package (from composer.lock), for transitive advisories.
     *
     * @return array<string, list<string>>
     */
    private function parents(): array
    {
        $lock = json_decode((string) @file_get_contents(rtrim($this->projectDir, '/').'/composer.lock'), true);

        if (!\is_array($lock)) {
            return [];
        }

        $parents = [];

        foreach (array_merge((array) ($lock['packages'] ?? []), (array) ($lock['packages-dev'] ?? [])) as $package) {
            if (!\is_array($package) || !isset($package['name'])) {
                continue;
            }

            foreach (array_keys((array) ($package['require'] ?? [])) as $required) {
                $parents[(string) $required][] = (string) $package['name'];
            }
        }

        return $parents;
    }
}
