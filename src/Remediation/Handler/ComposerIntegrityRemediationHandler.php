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
use Vtinnovations\ContaoSecuritySuite\Extensions\ComposerIntegrityAnalyzer;
use Vtinnovations\ContaoSecuritySuite\Extensions\ComposerRunner;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRecord;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationApplication;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationEligibility;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationPreview;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationText;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationVerification;
use Vtinnovations\ContaoSecuritySuite\Remediation\VerifiesRemediation;

/**
 * AUTO_CONFIRM: realign the installed packages with the committed `composer.lock` by running
 * `composer install --no-scripts --no-plugins`.
 *
 * This is the only deterministic Composer repair: it installs exactly what the lock pins, never
 * resolves new versions. It is therefore offered only when `composer.json` is valid and a
 * `composer.lock` exists. A missing lock file would need a full dependency resolution
 * (`composer update`), which can change every package — that stays a person's decision and the
 * guidance says so. Verification re-runs the integrity analysis; the finding resolves only when
 * the metadata is consistent. There is no rollback: the previous state was the inconsistent one.
 */
final class ComposerIntegrityRemediationHandler extends AbstractRemediationHandler implements VerifiesRemediation
{
    public function __construct(
        private readonly ComposerIntegrityAnalyzer $analyzer,
        private readonly ComposerRunner $composer,
        private readonly string $projectDir,
        ?RemediationText $text = null,
    ) {
        $this->useText($text);
    }

    public function key(): string
    {
        return 'extensions.composer_install';
    }

    public function class(): RemediationClass
    {
        return RemediationClass::AutoConfirm;
    }

    public function supports(FindingRecord $finding): bool
    {
        return 'extensions.composer_integrity' === $finding->checkKey;
    }

    public function labelKey(): string
    {
        return 'resolvePackage';
    }

    public function preview(FindingRecord $finding): RemediationPreview
    {
        $report = $this->analyzer->analyze();

        return new RemediationPreview(
            class: RemediationClass::AutoConfirm,
            currentState: $this->t('composerIntegrity.current', [implode(' ', $report->issues)]),
            proposedState: $this->t('composerIntegrity.proposed'),
            whyItHelps: $this->t('composerIntegrity.why'),
            compatibilityImpact: $this->t('composerIntegrity.compat'),
            rollbackAvailable: false,
            changes: [$this->t('composerIntegrity.change')],
            verification: $this->t('composerIntegrity.verify'),
        );
    }

    public function canRun(FindingRecord $finding): RemediationEligibility
    {
        $report = $this->analyzer->analyze();

        if ($report->isHealthy()) {
            return RemediationEligibility::no($this->t('composerIntegrity.nothing'));
        }

        if (!$report->composerJsonValid) {
            return RemediationEligibility::no($this->t('composerIntegrity.invalidJson'));
        }

        if (!$report->composerLockPresent) {
            return RemediationEligibility::no($this->t('composerIntegrity.noLock'));
        }

        if (!$this->composer->isAvailable()) {
            return RemediationEligibility::no($this->t('composerIntegrity.noComposer'));
        }

        $root = rtrim($this->projectDir, '/');

        if (!is_dir($root.'/vendor') ? !is_writable($root) : !is_writable($root.'/vendor')) {
            return RemediationEligibility::no($this->t('composerIntegrity.notWritable'));
        }

        return RemediationEligibility::yes();
    }

    public function apply(FindingRecord $finding, string $actor): RemediationApplication
    {
        $run = $this->composer->run(['install', '--no-scripts', '--no-plugins'], 900);

        if (0 !== $run['exitCode']) {
            throw new \RuntimeException('composer install failed: '.mb_substr($run['stderr'], 0, 300));
        }

        return new RemediationApplication($this->t('composerIntegrity.summary'), [$this->t('composerIntegrity.change')], false, []);
    }

    public function verify(FindingRecord $finding): RemediationVerification
    {
        return $this->analyzer->analyze()->isHealthy()
            ? RemediationVerification::verified()
            : RemediationVerification::failed('the Composer metadata is still inconsistent');
    }

    public function rollback(FindingRecord $finding, array $snapshot, string $actor): void
    {
        throw new \RuntimeException('Composer installs are not rolled back automatically.');
    }
}
