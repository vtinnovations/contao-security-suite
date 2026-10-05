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
use Vtinnovations\ContaoSecuritySuite\System\SystemInspector;
use Vtinnovations\ContaoSecuritySuite\System\UserIniFile;

/**
 * AUTO_CONFIRM: harden the PHP session-cookie flags through the project-local `.user.ini`
 * (the same safe, rollback-able mechanism as the PHP runtime handler).
 *
 *  - session.cookie_httponly = 1 when it is off;
 *  - session.cookie_samesite = Lax when it is unset or "None";
 *  - session.cookie_secure = 1 only when the current request is HTTPS (otherwise setting it
 *    would stop the session working over http and lock the administrator out).
 *
 * PHP re-reads `.user.ini` only after `user_ini.cache_ttl`, so the result is PENDING until the
 * next scan observes the new flags — the finding is never resolved on the strength of a write.
 */
final class SessionCookieRemediationHandler extends AbstractRemediationHandler implements VerifiesRemediation
{
    /** @var array<string, string>|null */
    private ?array $applied = null;

    public function __construct(
        private readonly SystemInspector $system,
        private readonly UserIniFile $userIni,
        ?RemediationText $text = null,
    ) {
        $this->useText($text);
    }

    public function key(): string
    {
        return 'system.session_cookies';
    }

    public function class(): RemediationClass
    {
        return RemediationClass::AutoConfirm;
    }

    public function supports(FindingRecord $finding): bool
    {
        return 'system.session_cookies' === $finding->checkKey;
    }

    public function labelKey(): string
    {
        return 'fixPhp';
    }

    public function preview(FindingRecord $finding): RemediationPreview
    {
        $plan = $this->plan();

        return new RemediationPreview(
            class: RemediationClass::AutoConfirm,
            currentState: $this->t('session.current', [implode(', ', array_keys($plan))]),
            proposedState: $this->t('session.proposed', [$this->userIni->filename()]),
            whyItHelps: $this->t('session.why'),
            compatibilityImpact: $this->t('session.compat', [$this->userIni->cacheTtl()]),
            rollbackAvailable: true,
            changes: array_map(fn (string $name, string $value): string => $this->t('phpRuntime.changeIni', [$name, $value, $this->userIni->filename()]), array_keys($plan), array_values($plan)),
            verification: $this->t('phpRuntime.verify', [$this->userIni->cacheTtl()]),
        );
    }

    public function canRun(FindingRecord $finding): RemediationEligibility
    {
        if ([] === $this->plan()) {
            return RemediationEligibility::no($this->t('session.nothing'));
        }

        $reason = $this->userIni->unsupportedReason();

        return null === $reason ? RemediationEligibility::yes() : RemediationEligibility::no($this->t('userIni.'.$reason));
    }

    public function apply(FindingRecord $finding, string $actor): RemediationApplication
    {
        $plan = $this->plan();

        if ([] === $plan) {
            return RemediationApplication::noop($this->t('session.nothing'));
        }

        $previous = $this->userIni->apply($plan);
        $this->applied = $plan;

        return new RemediationApplication(
            $this->t('session.summary', [\count($plan)]),
            array_map(fn (string $name, string $value): string => $this->t('phpRuntime.changeIni', [$name, $value, $this->userIni->filename()]), array_keys($plan), array_values($plan)),
            true,
            ['userIni' => ['previous' => $previous]],
        );
    }

    public function verify(FindingRecord $finding): RemediationVerification
    {
        if (null === $this->applied || !$this->userIni->declares($this->applied)) {
            return RemediationVerification::failed('the .user.ini does not contain the expected directives');
        }

        return RemediationVerification::pending($this->t('phpRuntime.pending', [$this->userIni->cacheTtl()]));
    }

    public function rollback(FindingRecord $finding, array $snapshot, string $actor): void
    {
        if (!isset($snapshot['userIni']) || !\is_array($snapshot['userIni'])) {
            throw new \RuntimeException('There is no record of the previous PHP configuration.');
        }

        $previous = $snapshot['userIni']['previous'] ?? null;
        $this->userIni->restore(\is_string($previous) ? $previous : null);
    }

    /**
     * @return array<string, string>
     */
    private function plan(): array
    {
        $cookies = $this->system->sessionCookies();
        $plan = [];

        if (!$cookies['httponly']) {
            $plan['session.cookie_httponly'] = '1';
        }

        if (!$cookies['secure'] && true === $this->system->isHttps()) {
            $plan['session.cookie_secure'] = '1';
        }

        if (!\in_array($cookies['samesite'], ['lax', 'strict'], true)) {
            $plan['session.cookie_samesite'] = 'Lax';
        }

        return $plan;
    }
}
