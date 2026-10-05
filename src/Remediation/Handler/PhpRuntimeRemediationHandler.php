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
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRecord;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationApplication;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationEligibility;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationPreview;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationText;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationVerification;
use Vtinnovations\ContaoSecuritySuite\Remediation\VerifiesRemediation;
use Vtinnovations\ContaoSecuritySuite\Settings\SecuritySuiteSettings;
use Vtinnovations\ContaoSecuritySuite\Settings\SettingSchema;
use Vtinnovations\ContaoSecuritySuite\System\SystemInspector;
use Vtinnovations\ContaoSecuritySuite\System\UserIniFile;

/**
 * AUTO_CONFIRM: fix the PHP runtime findings the application can control.
 *
 *  - display_errors / display_startup_errors in production → a managed block in the
 *    document-root `.user.ini` (project-local; unrelated directives preserved; the previous
 *    content is the rollback snapshot; never a global php.ini);
 *  - expose_php → the Security Suite setting that removes PHP's X-Powered-By header
 *    (expose_php itself is PHP_INI_SYSTEM and cannot be set from a project file);
 *  - allow_url_include → NOT fixable here (PHP_INI_SYSTEM): the preview says so and the
 *    guidance gives the exact php.ini / pool line. The finding stays open until it is fixed.
 *
 * Verification never trusts the write alone: the setting is re-read, the `.user.ini` is read
 * back, and — because PHP only re-reads `.user.ini` after `user_ini.cache_ttl` — a `.user.ini`
 * change is reported as PENDING until the next scan observes it.
 */
final class PhpRuntimeRemediationHandler extends AbstractRemediationHandler implements VerifiesRemediation
{
    /** @var array{userIni: array<string, string>, hideHeader: bool}|null */
    private ?array $applied = null;

    public function __construct(
        private readonly SystemInspector $system,
        private readonly UserIniFile $userIni,
        private readonly SecuritySuiteSettings $settings,
        ?RemediationText $text = null,
    ) {
        $this->useText($text);
    }

    public function key(): string
    {
        return 'system.php_runtime';
    }

    public function class(): RemediationClass
    {
        return RemediationClass::AutoConfirm;
    }

    public function supports(FindingRecord $finding): bool
    {
        return 'system.php_runtime' === $finding->checkKey;
    }

    public function labelKey(): string
    {
        return 'fixPhp';
    }

    public function preview(FindingRecord $finding): RemediationPreview
    {
        $plan = $this->plan();
        $changes = [];

        foreach ($plan['userIni'] as $name => $value) {
            $changes[] = $this->t('phpRuntime.changeIni', [$name, $value, (string) $this->userIni->filename()]);
        }

        if ($plan['hideHeader']) {
            $changes[] = $this->t('phpRuntime.changeHeader');
        }

        $notes = [];

        if ($plan['blocked']) {
            $notes[] = $this->t('phpRuntime.blocked');
        }

        return new RemediationPreview(
            class: RemediationClass::AutoConfirm,
            currentState: $this->t('phpRuntime.current', [implode(', ', $this->flagged())]),
            proposedState: trim($this->t('phpRuntime.proposed').' '.implode(' ', $notes)),
            whyItHelps: $this->t('phpRuntime.why'),
            compatibilityImpact: $this->t('phpRuntime.compat', [$this->userIni->cacheTtl()]),
            rollbackAvailable: true,
            changes: $changes,
            verification: $this->t('phpRuntime.verify', [$this->userIni->cacheTtl()]),
        );
    }

    public function canRun(FindingRecord $finding): RemediationEligibility
    {
        $plan = $this->plan();

        if ([] === $plan['userIni'] && !$plan['hideHeader']) {
            return RemediationEligibility::no($plan['blocked'] ? $this->t('phpRuntime.onlyBlocked') : $this->t('phpRuntime.nothing'));
        }

        if ([] !== $plan['userIni'] && !$plan['hideHeader']) {
            $reason = $this->userIni->unsupportedReason();

            if (null !== $reason) {
                return RemediationEligibility::no($this->t('userIni.'.$reason));
            }
        }

        return RemediationEligibility::yes();
    }

    public function apply(FindingRecord $finding, string $actor): RemediationApplication
    {
        $plan = $this->plan();
        $snapshot = [];
        $changes = [];
        $userIniApplied = [];

        if ([] !== $plan['userIni'] && null === $this->userIni->unsupportedReason()) {
            $previous = $this->userIni->apply($plan['userIni']);
            $snapshot['userIni'] = ['previous' => $previous];
            $userIniApplied = $plan['userIni'];

            foreach ($plan['userIni'] as $name => $value) {
                $changes[] = $this->t('phpRuntime.changeIni', [$name, $value, $this->userIni->filename()]);
            }
        }

        $hide = false;

        if ($plan['hideHeader']) {
            $result = $this->settings->update([SettingSchema::HIDE_PHP_VERSION_HEADER => '1'], $actor);

            if ([] !== $result->errors) {
                throw new \RuntimeException('The setting was rejected: '.implode('; ', $result->errors));
            }

            $snapshot['hideHeader'] = ['previous' => false];
            $hide = true;
            $changes[] = $this->t('phpRuntime.changeHeader');
        }

        if ([] === $changes) {
            throw new \RuntimeException('Nothing could be applied.');
        }

        $this->applied = ['userIni' => $userIniApplied, 'hideHeader' => $hide];

        return new RemediationApplication($this->t('phpRuntime.summary', [\count($changes)]), $changes, true, $snapshot);
    }

    public function verify(FindingRecord $finding): RemediationVerification
    {
        $applied = $this->applied ?? ['userIni' => [], 'hideHeader' => false];

        if ($applied['hideHeader'] && !$this->settings->hidePhpVersionHeader()) {
            return RemediationVerification::failed('the header setting is not active');
        }

        if ([] !== $applied['userIni'] && !$this->userIni->declares($applied['userIni'])) {
            return RemediationVerification::failed('the .user.ini does not contain the expected directives');
        }

        $remaining = $this->plan();

        if ($remaining['blocked']) {
            return RemediationVerification::failed('allow_url_include is still on (php.ini only)');
        }

        if ([] !== $applied['userIni']) {
            return RemediationVerification::pending($this->t('phpRuntime.pending', [$this->userIni->cacheTtl()]));
        }

        return $remaining['hideHeader'] || [] !== $remaining['userIni']
            ? RemediationVerification::failed('the condition is still present')
            : RemediationVerification::verified();
    }

    public function rollback(FindingRecord $finding, array $snapshot, string $actor): void
    {
        if ([] === $snapshot) {
            throw new \RuntimeException('There is no record of the previous PHP configuration.');
        }

        if (isset($snapshot['userIni']) && \is_array($snapshot['userIni'])) {
            $previous = $snapshot['userIni']['previous'] ?? null;
            $this->userIni->restore(\is_string($previous) ? $previous : null);
        }

        if (isset($snapshot['hideHeader'])) {
            $this->settings->update([SettingSchema::HIDE_PHP_VERSION_HEADER => '0'], $actor);
        }
    }

    /**
     * @return array{userIni: array<string, string>, hideHeader: bool, blocked: bool}
     */
    private function plan(): array
    {
        $userIni = [];

        if ($this->system->isProduction() && $this->system->iniBool('display_errors')) {
            $userIni['display_errors'] = 'Off';
        }

        if ($this->system->isProduction() && $this->system->iniBool('display_startup_errors')) {
            $userIni['display_startup_errors'] = 'Off';
        }

        return [
            'userIni' => $userIni,
            'hideHeader' => $this->system->iniBool('expose_php') && !$this->settings->hidePhpVersionHeader(),
            'blocked' => $this->system->iniBool('allow_url_include'),
        ];
    }

    /**
     * @return list<string>
     */
    private function flagged(): array
    {
        $names = [];

        foreach (['allow_url_include', 'display_errors', 'display_startup_errors', 'expose_php'] as $directive) {
            if ($this->system->iniBool($directive) && ('display_errors' !== $directive && 'display_startup_errors' !== $directive || $this->system->isProduction())) {
                $names[] = $directive;
            }
        }

        return $names;
    }
}
