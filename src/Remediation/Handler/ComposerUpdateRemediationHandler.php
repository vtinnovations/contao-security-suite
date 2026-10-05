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

use Vtinnovations\ContaoSecuritySuite\Enum\RemediationClass;
use Vtinnovations\ContaoSecuritySuite\Extensions\Advisory;
use Vtinnovations\ContaoSecuritySuite\Extensions\AuditReport;
use Vtinnovations\ContaoSecuritySuite\Extensions\ComposerAuditRunner;
use Vtinnovations\ContaoSecuritySuite\Extensions\ComposerInventory;
use Vtinnovations\ContaoSecuritySuite\Extensions\ComposerRunner;
use Vtinnovations\ContaoSecuritySuite\Extensions\DependencyAudit;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRecord;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationApplication;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationEligibility;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationPreview;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationText;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationVerification;
use Vtinnovations\ContaoSecuritySuite\Remediation\VerifiesRemediation;

/**
 * AUTO_CONFIRM: update exactly the packages Composer's advisory database reports as vulnerable.
 *
 * It is a *constrained* partial update — `composer update <pkg> [<pkg> …]`, never an unrestricted
 * `composer update` — run with `--no-scripts --no-plugins` so nothing executes in the web request:
 *
 *  1. a `--dry-run` first; the real run only proceeds when the plan removes nothing, downgrades
 *     nothing, touches no `contao/*` package that is not itself a target and stays within a small
 *     package budget — anything broader is a compatibility decision for a person;
 *  2. `composer.json` and `composer.lock` are backed up outside the web root before the real run;
 *  3. a fresh `composer audit --locked` proves the advisories are gone. Only then is the finding
 *     resolved ("unavailable" or "still vulnerable" is never "fixed").
 *
 * Rollback restores the two files and re-installs the previous lock (`composer install`). Contao's
 * own post-update tasks (cache warm-up, database check) are scripts and are intentionally not run
 * here — the summary tells the administrator to run them (Contao Manager / `composer install`).
 */
final class ComposerUpdateRemediationHandler extends AbstractRemediationHandler implements VerifiesRemediation
{
    /** Most packages one remediation may change (targets plus whatever Composer must move with them). */
    private const PACKAGE_BUDGET = 12;

    private const BACKUP_DIR = 'var/contao_security_suite/backups';

    public function __construct(
        private readonly DependencyAudit $audit,
        private readonly ComposerAuditRunner $auditRunner,
        private readonly ComposerInventory $inventory,
        private readonly ComposerRunner $composer,
        private readonly string $projectDir,
        ?RemediationText $text = null,
    ) {
        $this->useText($text);
    }

    public function key(): string
    {
        return 'extensions.update_vulnerable';
    }

    public function class(): RemediationClass
    {
        return RemediationClass::AutoConfirm;
    }

    public function supports(FindingRecord $finding): bool
    {
        return 'extensions.known_vulnerabilities' === $finding->checkKey;
    }

    public function labelKey(): string
    {
        return 'updatePackage';
    }

    public function preview(FindingRecord $finding): RemediationPreview
    {
        $targets = $this->targets();
        $direct = $this->directNames();

        return new RemediationPreview(
            class: RemediationClass::AutoConfirm,
            currentState: $this->t('composerUpdate.current', [\count($targets), implode(', ', $targets)]),
            proposedState: $this->t('composerUpdate.proposed', [implode(' ', $targets)]),
            whyItHelps: $this->t('composerUpdate.why'),
            compatibilityImpact: $this->t('composerUpdate.compat', [self::PACKAGE_BUDGET]),
            rollbackAvailable: true,
            changes: array_map(
                fn (string $name): string => $this->t(\in_array($name, $direct, true) ? 'composerUpdate.changeDirect' : 'composerUpdate.changeTransitive', [$name]),
                $targets,
            ),
            verification: $this->t('composerUpdate.verify'),
        );
    }

    public function canRun(FindingRecord $finding): RemediationEligibility
    {
        if ([] === $this->targets()) {
            return RemediationEligibility::no($this->t('composerUpdate.nothing'));
        }

        if (!$this->composer->isAvailable()) {
            return RemediationEligibility::no($this->t('composerUpdate.noComposer'));
        }

        foreach (['composer.json', 'composer.lock'] as $file) {
            $path = rtrim($this->projectDir, '/').'/'.$file;

            if (!is_file($path) || !is_writable($path)) {
                return RemediationEligibility::no($this->t('composerUpdate.notWritable', [$file]));
            }
        }

        if (!is_dir(rtrim($this->projectDir, '/').'/vendor') || !is_writable(rtrim($this->projectDir, '/').'/vendor')) {
            return RemediationEligibility::no($this->t('composerUpdate.notWritable', ['vendor/']));
        }

        return RemediationEligibility::yes();
    }

    public function apply(FindingRecord $finding, string $actor): RemediationApplication
    {
        $targets = $this->targets();

        if ([] === $targets) {
            return RemediationApplication::noop($this->t('composerUpdate.nothing'));
        }

        // 1. dry-run guard
        $dry = $this->composer->run(['update', ...$targets, '--dry-run', '--no-scripts', '--no-plugins'], 300);

        if (0 !== $dry['exitCode']) {
            throw new \RuntimeException('composer dry-run failed: '.mb_substr($dry['stderr'], 0, 300));
        }

        $planned = $this->plannedChanges($dry['stdout'].$dry['stderr']);

        if ($planned['removed'] > 0 || $planned['downgraded'] > 0) {
            throw new \RuntimeException('The dry-run would remove or downgrade packages.');
        }

        if ($planned['upgraded'] > self::PACKAGE_BUDGET) {
            throw new \RuntimeException('The dry-run would change more packages than a constrained update allows.');
        }

        foreach ($planned['names'] as $name) {
            if (str_starts_with($name, 'contao/') && !\in_array($name, $targets, true)) {
                throw new \RuntimeException('The dry-run would update a Contao core package that is not a target.');
            }
        }

        if (0 === $planned['upgraded']) {
            throw new \RuntimeException('Composer reports nothing to update — a version constraint in composer.json blocks the fixed release.');
        }

        // 2. backup outside the web root
        $backup = $this->backup();

        // 3. the real, constrained update
        $run = $this->composer->run(['update', ...$targets, '--no-scripts', '--no-plugins'], 900);

        if (0 !== $run['exitCode']) {
            $this->restoreFiles($backup);

            throw new \RuntimeException('composer update failed: '.mb_substr($run['stderr'], 0, 300));
        }

        return new RemediationApplication(
            $this->t('composerUpdate.summary', [\count($planned['names'])]),
            array_map(fn (string $n): string => $this->t('composerUpdate.updated', [$n]), $planned['names']),
            true,
            ['backup' => $backup, 'packages' => $planned['names']],
        );
    }

    public function verify(FindingRecord $finding): RemediationVerification
    {
        $report = $this->auditRunner->run(time(), true);

        if (AuditReport::COMPLETED !== $report->status) {
            return RemediationVerification::failed('the Composer audit could not run after the update');
        }

        if ($report->hasVulnerabilities()) {
            $names = array_values(array_unique(array_map(static fn (Advisory $a): string => $a->packageName, $report->advisories)));

            return RemediationVerification::failed('advisories remain for: '.implode(', ', $names));
        }

        return RemediationVerification::verified();
    }

    public function rollback(FindingRecord $finding, array $snapshot, string $actor): void
    {
        $backup = (string) ($snapshot['backup'] ?? '');

        if ('' === $backup) {
            throw new \RuntimeException('No Composer backup was recorded.');
        }

        $this->restoreFiles($backup);

        $run = $this->composer->run(['install', '--no-scripts', '--no-plugins'], 900);

        if (0 !== $run['exitCode']) {
            throw new \RuntimeException('composer install failed while restoring the previous packages.');
        }
    }

    /**
     * @return list<string> the vulnerable package names from the last stored advisory audit
     */
    private function targets(): array
    {
        $report = $this->audit->cached();

        if (null === $report || AuditReport::COMPLETED !== $report->status) {
            return [];
        }

        $names = array_map(static fn (Advisory $a): string => $a->packageName, $report->advisories);
        $names = array_values(array_unique(array_filter($names, static fn (string $n): bool => (bool) preg_match('#^[a-z0-9]([_.-]?[a-z0-9]+)*/[a-z0-9](([_.]|-{1,2})?[a-z0-9]+)*$#', $n))));
        sort($names);

        return $names;
    }

    /**
     * @return list<string>
     */
    private function directNames(): array
    {
        return array_map(static fn ($p): string => $p->name, array_filter($this->inventory->packages(), static fn ($p): bool => $p->direct));
    }

    /**
     * @return array{upgraded: int, removed: int, downgraded: int, names: list<string>}
     */
    private function plannedChanges(string $output): array
    {
        preg_match_all('/^\s*-\s*Upgrading\s+([a-z0-9_.\/-]+)\s/mi', $output, $up);
        preg_match_all('/^\s*-\s*Removing\s+/mi', $output, $rm);
        preg_match_all('/^\s*-\s*Downgrading\s+/mi', $output, $down);

        return [
            'upgraded' => \count($up[1]),
            'removed' => \count($rm[0]),
            'downgraded' => \count($down[0]),
            'names' => array_values(array_unique(array_map('strtolower', $up[1]))),
        ];
    }

    private function backup(): string
    {
        $root = rtrim($this->projectDir, '/');
        $name = 'composer-'.date('Ymd-His').'-'.bin2hex(random_bytes(3));
        $dir = $root.'/'.self::BACKUP_DIR.'/'.$name;

        if (!@mkdir($dir, 0775, true) && !is_dir($dir)) {
            throw new \RuntimeException('The backup directory could not be created.');
        }

        foreach (['composer.json', 'composer.lock'] as $file) {
            if (!@copy($root.'/'.$file, $dir.'/'.$file)) {
                throw new \RuntimeException('composer.json / composer.lock could not be backed up.');
            }
        }

        return $name;
    }

    private function restoreFiles(string $name): void
    {
        if (!preg_match('/^composer-\d{8}-\d{6}-[a-f0-9]{6}$/', $name)) {
            throw new \RuntimeException('Invalid backup reference.');
        }

        $root = rtrim($this->projectDir, '/');
        $dir = $root.'/'.self::BACKUP_DIR.'/'.$name;

        foreach (['composer.json', 'composer.lock'] as $file) {
            if (!is_file($dir.'/'.$file) || !@copy($dir.'/'.$file, $root.'/'.$file)) {
                throw new \RuntimeException('The Composer files could not be restored from the backup.');
            }
        }
    }
}
