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

use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRecord;
use Vtinnovations\ContaoSecuritySuite\Remediation\GuidanceSource;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationGuidance;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationText;
use Vtinnovations\ContaoSecuritySuite\System\SystemInspector;
use Vtinnovations\ContaoSecuritySuite\System\UserIniFile;

/**
 * Exact guidance for the server-level findings, built from what the application can observe:
 * the SAPI, whether `.user.ini` is usable and why not, the trusted-proxy ranges actually
 * configured and the current client address, and the reason a finding needs a person.
 */
final class SystemGuidance implements GuidanceSource
{
    private const KEYS = [
        'system.php_runtime', 'system.session_cookies', 'system.trusted_proxies',
        'server.app_debug', 'server.php_version', 'contao.version', 'authentication.request_token',
    ];

    public function __construct(
        private readonly SystemInspector $system,
        private readonly UserIniFile $userIni,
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
            'system.php_runtime' => $this->phpRuntime(),
            'system.session_cookies' => $this->session(),
            'system.trusted_proxies' => $this->proxies(),
            'server.app_debug' => $this->appDebug(),
            'server.php_version' => new RemediationGuidance([$this->text->t('guide.phpVersion', [$this->system->phpVersion()])], null, null, $this->text->t('guide.reason.upgrade')),
            'contao.version' => new RemediationGuidance([$this->text->t('guide.contaoVersion', [$this->system->contaoVersion()])], null, null, $this->text->t('guide.reason.upgrade')),
            default => new RemediationGuidance([$this->text->t('guide.requestToken')], null, null, $this->text->t('guide.reason.requestToken')),
        };
    }

    private function phpRuntime(): RemediationGuidance
    {
        $steps = [];

        if ($this->system->iniBool('allow_url_include')) {
            $steps[] = $this->text->t('guide.phpIni.allowUrlInclude');
        }

        if ($this->system->isProduction() && ($this->system->iniBool('display_errors') || $this->system->iniBool('display_startup_errors'))) {
            $reason = $this->userIni->unsupportedReason();
            $steps[] = null === $reason ? $this->text->t('guide.phpIni.displayErrorsUserIni', [$this->userIni->filename()]) : $this->text->t('userIni.'.$reason);
            $steps[] = $this->text->t('guide.phpIni.displayErrorsPhpIni');
        }

        if ($this->system->iniBool('expose_php')) {
            $steps[] = $this->text->t('guide.phpIni.exposePhp');
        }

        return new RemediationGuidance($steps, null, null, $this->text->t('guide.reason.phpIniSystem'));
    }

    private function session(): RemediationGuidance
    {
        $reason = $this->userIni->unsupportedReason();

        return new RemediationGuidance([
            null === $reason ? $this->text->t('guide.session.userIni', [$this->userIni->filename()]) : $this->text->t('userIni.'.$reason),
            $this->text->t('guide.session.symfony'),
        ], null, null, $this->text->t('guide.reason.sessionConfig'));
    }

    private function proxies(): RemediationGuidance
    {
        $trusted = $this->system->trustedInfrastructure();

        return new RemediationGuidance([
            $this->text->t('guide.proxies.current', [implode(', ', $trusted['proxies'])]),
            $this->text->t('guide.proxies.how'),
            $this->text->t('guide.proxies.example'),
            $this->text->t('guide.proxies.after'),
        ], null, null, $this->text->t('guide.reason.proxies'));
    }

    private function appDebug(): RemediationGuidance
    {
        return new RemediationGuidance([
            $this->text->t('guide.appDebug.how'),
            $this->text->t('guide.appDebug.server'),
        ], null, null, $this->text->t('guide.reason.appDebug'));
    }
}
