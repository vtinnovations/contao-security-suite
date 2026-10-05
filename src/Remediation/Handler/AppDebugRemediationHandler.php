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

/**
 * AUTO_CONFIRM: switch debug mode off in production by writing `APP_DEBUG=0` to the project's
 * `.env.local` (the file Symfony's Dotenv loads after `.env`).
 *
 * Only that one variable is touched — every other line in the file is preserved — and the
 * previous content (or "file did not exist") is the rollback snapshot. The environment is read
 * when the kernel boots, and a real server environment variable overrides the file, so the
 * result is PENDING: the next scan (a fresh boot) proves it. If a server-level APP_DEBUG still
 * wins, the finding simply stays open.
 */
final class AppDebugRemediationHandler extends AbstractRemediationHandler implements VerifiesRemediation
{
    private const FILE = '.env.local';

    public function __construct(
        private readonly SystemInspector $system,
        private readonly string $projectDir,
        ?RemediationText $text = null,
    ) {
        $this->useText($text);
    }

    public function key(): string
    {
        return 'server.app_debug';
    }

    public function class(): RemediationClass
    {
        return RemediationClass::AutoConfirm;
    }

    public function supports(FindingRecord $finding): bool
    {
        return 'server.app_debug' === $finding->checkKey;
    }

    public function labelKey(): string
    {
        return 'fixIssue';
    }

    public function preview(FindingRecord $finding): RemediationPreview
    {
        return new RemediationPreview(
            class: RemediationClass::AutoConfirm,
            currentState: $this->t('appDebug.current'),
            proposedState: $this->t('appDebug.proposed', [self::FILE]),
            whyItHelps: $this->t('appDebug.why'),
            compatibilityImpact: $this->t('appDebug.compat'),
            rollbackAvailable: true,
            changes: [$this->t('appDebug.change', [self::FILE])],
            verification: $this->t('appDebug.verify'),
        );
    }

    public function canRun(FindingRecord $finding): RemediationEligibility
    {
        if (!$this->system->isProduction() || !$this->system->isDebug()) {
            return RemediationEligibility::no($this->t('appDebug.nothing'));
        }

        $path = $this->path();

        if (is_file($path) ? !is_writable($path) : !is_writable(rtrim($this->projectDir, '/'))) {
            return RemediationEligibility::no($this->t('appDebug.notWritable', [self::FILE]));
        }

        return RemediationEligibility::yes();
    }

    public function apply(FindingRecord $finding, string $actor): RemediationApplication
    {
        $path = $this->path();
        $previous = is_file($path) ? (string) @file_get_contents($path) : null;

        $this->write($path, self::setDebugOff($previous ?? ''));

        return new RemediationApplication(
            $this->t('appDebug.summary', [self::FILE]),
            [$this->t('appDebug.change', [self::FILE])],
            true,
            ['previous' => $previous],
        );
    }

    public function verify(FindingRecord $finding): RemediationVerification
    {
        $path = $this->path();
        $content = is_file($path) ? (string) @file_get_contents($path) : '';

        if (!preg_match('/^\s*APP_DEBUG\s*=\s*(?:0|false|"0"|\'0\')\s*$/mi', $content)) {
            return RemediationVerification::failed('.env.local does not contain APP_DEBUG=0');
        }

        // The running kernel was booted with the old value; the next boot proves it.
        return RemediationVerification::pending($this->t('appDebug.pending'));
    }

    public function rollback(FindingRecord $finding, array $snapshot, string $actor): void
    {
        if (!\array_key_exists('previous', $snapshot)) {
            throw new \RuntimeException('There is no record of the previous environment file.');
        }

        $path = $this->path();

        if (null === $snapshot['previous']) {
            if (is_file($path) && !@unlink($path)) {
                throw new \RuntimeException('The environment file could not be removed.');
            }

            return;
        }

        $this->write($path, (string) $snapshot['previous']);
    }

    /** Replace or append APP_DEBUG, preserving every other line verbatim. */
    public static function setDebugOff(string $content): string
    {
        $content = str_replace("\r\n", "\n", $content);
        $count = 0;
        $out = preg_replace('/^(\s*APP_DEBUG\s*=).*$/mi', '${1}0', $content, -1, $count);
        $out = \is_string($out) ? $out : $content;

        if (0 === $count) {
            $out = rtrim($out, "\n");
            $out .= ('' === $out ? '' : "\n").'APP_DEBUG=0';
        }

        return rtrim($out, "\n")."\n";
    }

    private function path(): string
    {
        return rtrim($this->projectDir, '/').'/'.self::FILE;
    }

    private function write(string $path, string $content): void
    {
        $tmp = $path.'.secsuite-'.bin2hex(random_bytes(4)).'.tmp';

        if (false === @file_put_contents($tmp, $content)) {
            throw new \RuntimeException('The environment file could not be written.');
        }

        @chmod($tmp, is_file($path) ? (@fileperms($path) & 0777) : 0640);

        if (!@rename($tmp, $path)) {
            @unlink($tmp);

            throw new \RuntimeException('The environment file could not be replaced.');
        }
    }
}
